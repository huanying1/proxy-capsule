use crate::config::{Profile, Settings};
use serde::Deserialize;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::{
    env,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_millis(180);

fn hidden(command: &mut Command) {
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    #[cfg(not(windows))]
    let _ = command;
}

fn cli() -> Result<Command, String> {
    let exe = env::current_exe().map_err(|_| "无法定位应用程序。".to_owned())?;
    let name = if cfg!(windows) {
        "proxy-capsule.exe"
    } else {
        "proxy-capsule"
    };
    let parent = exe
        .parent()
        .ok_or_else(|| "无法定位应用目录。".to_owned())?;
    let helper = parent.join(name);
    if helper.is_file() {
        let mut command = Command::new(helper);
        hidden(&mut command);
        return Ok(command);
    }
    #[cfg(debug_assertions)]
    for ancestor in parent.ancestors().skip(1).take(6) {
        let helper = ancestor.join(name);
        if ancestor.join("vpn_proxy.py").is_file() && helper.is_file() {
            let mut command = Command::new(helper);
            hidden(&mut command);
            return Ok(command);
        }
    }
    Err("请把 Proxy Capsule 命令行程序放在桌面应用旁边。".to_owned())
}

pub fn profiles(settings: &Settings) -> Result<Vec<Profile>, String> {
    let mut command = cli()?;
    command.arg("profiles");
    if !settings.profile_directory.is_empty() {
        command.args(["--directory", &settings.profile_directory]);
    }
    let output = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| "无法列出 VPN 配置。".to_owned())?;
    if !output.status.success() {
        return Err("无法读取 VPN 配置目录，请在设置中检查路径。".to_owned());
    }
    let mut profiles: Vec<Profile> =
        serde_json::from_slice(&output.stdout).map_err(|_| "无法读取 VPN 配置列表。".to_owned())?;
    for profile in &mut profiles {
        profile.format = if profile.format == "clash" {
            "yaml"
        } else {
            "ovpn"
        }
        .to_owned();
    }
    Ok(profiles)
}

#[derive(Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum ProxyEvent {
    Status {
        status: String,
    },
    Ready {
        port: u16,
        nonce: Option<String>,
        #[serde(rename = "proxyUrl")]
        proxy_url: String,
    },
    Error {
        code: String,
    },
    #[serde(other)]
    Other,
}

fn description(code: &str) -> &'static str {
    match code {
        "preparing" => "正在准备 VPN 组件…",
        "connecting" => "正在连接 VPN…",
        "vpn_auth" => "VPN 认证失败，请更新配置文件。",
        "vpn_timeout" => "VPN 暂未响应，请检查配置和网络。",
        "mihomo_missing" | "mihomo_not_found" => "未找到 Mihomo，请在设置中指定可执行文件。",
        "profile_invalid" | "profile_unsupported" => "配置无效或包含不支持的选项。",
        "profile_missing" | "no_profiles" => "没有找到 VPN 配置，请选择文件或配置文件夹。",
        "dependency" => "VPN 运行环境未就绪，请检查 WSL 或本机程序。",
        _ => "VPN 进程未能完成操作，请核对配置和命令行输出。",
    }
}

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        if let Some(mut stdin) = self.0.stdin.take() {
            let _ = stdin.write_all(b"stop\n");
        }
        if !wait_child(&mut self.0, Duration::from_secs(12)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn wait_child(child: &mut Child, grace: Duration) -> bool {
    let deadline = Instant::now() + grace;
    loop {
        if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(90));
    }
}

fn verify_socks(port: u16, nonce: Option<&str>) -> std::io::Result<()> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let timeout = Duration::from_millis(500);
    let mut socket = TcpStream::connect_timeout(&address, timeout)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    if let Some(nonce) = nonce {
        let expected = format!("OK {nonce}\n");
        let mut input = vec![0u8; expected.len()];
        socket.write_all(format!("VPNP/1 {nonce}\n").as_bytes())?;
        socket.read_exact(&mut input)?;
        if input != expected.as_bytes() {
            return Err(std::io::Error::other("invalid proxy probe"));
        }
    } else {
        let mut reply = [0u8; 2];
        socket.write_all(&[5, 1, 0])?;
        socket.read_exact(&mut reply)?;
        if reply != [5, 0] {
            return Err(std::io::Error::other("invalid SOCKS greeting"));
        }
    }
    Ok(())
}

pub struct BrowserRequest {
    pub url: String,
    pub new_window: bool,
}

pub fn run_session(
    folder: &Path,
    profile: Option<PathBuf>,
    settings: Settings,
    initial_url: Option<BrowserRequest>,
    urls: mpsc::Receiver<BrowserRequest>,
    cancel: &AtomicBool,
    report: impl Fn(&'static str, &str, Option<u16>),
) -> Result<(), String> {
    if cancel.load(Ordering::Acquire) {
        return Ok(());
    }
    let mut command = cli()?;
    command.arg("proxy");
    if let Some(profile) = profile {
        command.arg("--profile").arg(profile);
    }
    if !settings.profile_directory.is_empty() {
        command.args(["--directory", &settings.profile_directory]);
    }
    if !settings.mihomo_path.is_empty() {
        command.args(["--mihomo", &settings.mihomo_path]);
    }
    let mut proxy = Proxy(
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "无法启动 Proxy Capsule 命令行。".to_owned())?,
    );
    let stdout = proxy
        .0
        .stdout
        .take()
        .ok_or_else(|| "VPN 状态管道未建立。".to_owned())?;
    let (sender, events) = mpsc::channel();
    let _ = thread::Builder::new()
        .name("company-vpn-status".to_owned())
        .spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(event) =
                    serde_json::from_str::<ProxyEvent>(line.trim_start_matches('\u{feff}'))
                {
                    if sender.send(event).is_err() {
                        break;
                    }
                }
            }
        })
        .map_err(|_| "无法读取 VPN 状态。".to_owned())?;

    let (port, nonce) = loop {
        if cancel.load(Ordering::Acquire) {
            return Ok(());
        }
        match events.recv_timeout(POLL) {
            Ok(ProxyEvent::Status { status }) => report("connecting", description(&status), None),
            Ok(ProxyEvent::Ready {
                port,
                nonce,
                proxy_url,
            }) => {
                if port == 0
                    || proxy_url != format!("socks5://127.0.0.1:{port}")
                    || nonce.as_ref().is_some_and(|value| {
                        value.len() != 32 || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
                {
                    return Err("VPN 返回了无法验证的本机代理。".to_owned());
                }
                break (port, nonce);
            }
            Ok(ProxyEvent::Error { code }) => return Err(description(&code).to_owned()),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("VPN 进程已退出，请检查配置。".to_owned())
            }
            _ => {}
        }
    };

    report("connecting", "正在确认本机 SOCKS5 代理…", None);
    loop {
        if cancel.load(Ordering::Acquire) {
            return Ok(());
        }
        if verify_socks(port, nonce.as_deref()).is_ok() {
            break;
        }
        if !matches!(proxy.0.try_wait(), Ok(None)) {
            return Err("VPN 进程已退出，请重新连接。".to_owned());
        }
        thread::sleep(POLL);
    }
    if cancel.load(Ordering::Acquire) {
        return Ok(());
    }

    let mut browser = None;
    if let Some(request) = initial_url {
        open_browser(&mut browser, folder, port, &request, &report);
    } else {
        report("ready", "VPN 已连接", Some(port));
    }
    while !cancel.load(Ordering::Acquire) {
        match events.try_recv() {
            Ok(ProxyEvent::Error { code }) => return Err(description(&code).to_owned()),
            Err(mpsc::TryRecvError::Disconnected) => {
                return Err("VPN 已断开，请重新连接。".to_owned())
            }
            _ => {}
        }
        if !matches!(proxy.0.try_wait(), Ok(None)) {
            return Err("VPN 已断开，请重新连接。".to_owned());
        }
        if let Some(browser) = browser.as_mut() {
            if browser.reap_children() {
                report("ready", "专用浏览器已退出，请重新打开网页。", Some(port));
            }
        }
        match urls.recv_timeout(POLL) {
            Ok(request) if !cancel.load(Ordering::Acquire) => {
                open_browser(&mut browser, folder, port, &request, &report);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            _ => {}
        }
    }
    Ok(())
}

fn open_browser(
    browser: &mut Option<Browser>,
    folder: &Path,
    port: u16,
    request: &BrowserRequest,
    report: &impl Fn(&'static str, &str, Option<u16>),
) {
    let result = match browser {
        Some(opened) => opened.open(folder, port, request),
        None => Browser::start(folder, port, &request.url).map(|opened| {
            *browser = Some(opened);
        }),
    };
    match result {
        Ok(()) => report("ready", "VPN 已连接", Some(port)),
        Err(error) => report("ready", &error, Some(port)),
    }
}

#[derive(PartialEq, Eq)]
enum ProfileUsage {
    Available,
    MatchingProxy,
    Occupied,
}

fn available_profile(
    folder: &Path,
    name: &str,
    mut usage: impl FnMut(&Path) -> Result<ProfileUsage, String>,
) -> Result<PathBuf, String> {
    let mut number = 1;
    loop {
        let profile = if number == 1 {
            folder.join(name)
        } else {
            folder.join(format!("{name}-{number}"))
        };
        if usage(&profile)? == ProfileUsage::Available {
            return Ok(profile);
        }
        number += 1;
    }
}

struct Browser {
    exe: PathBuf,
    name: &'static str,
    profile: PathBuf,
    children: Vec<Child>,
}

impl Browser {
    fn start(folder: &Path, port: u16, url: &str) -> Result<Self, String> {
        let (exe, name) = find_browser()
            .ok_or_else(|| "未找到 Microsoft Edge、Google Chrome 或 Chromium。".to_owned())?;
        let profile = available_profile(folder, name, |path| profile_usage(path, port))?;
        let primary = spawn_browser(&exe, &profile, port, url, true)?;
        Ok(Self {
            exe,
            name,
            profile,
            children: vec![primary],
        })
    }

    fn open(&mut self, folder: &Path, port: u16, request: &BrowserRequest) -> Result<(), String> {
        self.reap_children();
        let mut new_window = request.new_window;
        if self.children.is_empty() {
            match profile_usage(&self.profile, port)? {
                ProfileUsage::Available => new_window = true,
                ProfileUsage::MatchingProxy => {}
                ProfileUsage::Occupied => {
                    self.profile =
                        available_profile(folder, self.name, |path| profile_usage(path, port))?;
                    new_window = true;
                }
            }
        }
        self.children.push(spawn_browser(
            &self.exe,
            &self.profile,
            port,
            &request.url,
            new_window,
        )?);
        Ok(())
    }

    fn reap_children(&mut self) -> bool {
        let mut failed = false;
        self.children.retain_mut(|process| {
            if let Ok(Some(status)) = process.try_wait() {
                failed |= !status.success();
                false
            } else {
                true
            }
        });
        failed
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        for child in self.children.iter_mut().rev() {
            close_browser(child, Duration::from_secs(4));
        }
    }
}

fn spawn_browser(
    exe: &Path,
    profile: &Path,
    port: u16,
    url: &str,
    new_window: bool,
) -> Result<Child, String> {
    browser_command(exe, profile, port, url, new_window)
        .spawn()
        .map_err(|_| "无法打开专用浏览器。".to_owned())
}

fn browser_command(exe: &Path, profile: &Path, port: u16, url: &str, new_window: bool) -> Command {
    let mut argument = std::ffi::OsString::from("--user-data-dir=");
    argument.push(profile);
    let mut command = Command::new(exe);
    command
        .arg(argument)
        .arg(format!("--proxy-server=socks5://127.0.0.1:{port}"))
        .args([
            "--proxy-bypass-list=<-loopback>",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-quic",
            "--disable-background-networking",
            "--disable-background-mode",
            "--no-first-run",
        ]);
    if new_window {
        command.arg("--new-window");
    }
    command
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "linux")]
    command.process_group(0);
    command
}

#[cfg(windows)]
fn find_browser() -> Option<(PathBuf, &'static str)> {
    let roots: Vec<_> = ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"]
        .into_iter()
        .filter_map(env::var_os)
        .map(PathBuf::from)
        .collect();
    for (name, file) in [
        ("Edge", r"Microsoft\Edge\Application\msedge.exe"),
        ("Chrome", r"Google\Chrome\Application\chrome.exe"),
    ] {
        if let Some(exe) = roots
            .iter()
            .map(|root| root.join(file))
            .find(|path| path.is_file())
        {
            return Some((exe, name));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_browser() -> Option<(PathBuf, &'static str)> {
    let path = env::var_os("PATH")?;
    for (name, file) in [
        ("Edge", "microsoft-edge"),
        ("Edge", "microsoft-edge-stable"),
        ("Chrome", "google-chrome"),
        ("Chrome", "google-chrome-stable"),
        ("Chromium", "chromium"),
        ("Chromium", "chromium-browser"),
    ] {
        if let Some(exe) = env::split_paths(&path)
            .filter(|root| root.is_absolute())
            .map(|root| root.join(file))
            .find(|path| path.is_file())
        {
            return Some((exe, name));
        }
    }
    None
}

#[cfg(windows)]
fn profile_usage(profile: &Path, port: u16) -> Result<ProfileUsage, String> {
    let root = env::var_os("SystemRoot")
        .map(PathBuf::from)
        .ok_or("找不到 Windows 目录。")?;
    let mut command = Command::new(root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"));
    hidden(&mut command);
    let script = r#"$ErrorActionPreference='Stop';
$pattern='(?i)(?:^|\s)"?--user-data-dir="?'+[regex]::Escape($env:CVB_PROFILE)+'(?:["\s]|$)';
$used=Get-CimInstance Win32_Process -Filter "Name='msedge.exe' OR Name='chrome.exe'" | Where-Object { $_.CommandLine -match $pattern };
if(-not $used){[Console]::Write('free');return}
$proxy='(?:^|\s)"?--proxy-server="?socks5://127\.0\.0\.1:'+$env:CVB_PORT+'(?:["\s]|$)';
$browser=@($used | Where-Object { $_.CommandLine -notmatch '(?:^|\s)"?--type=' });
if($browser.Count -gt 0 -and -not ($browser | Where-Object { $_.CommandLine -notmatch $proxy })){
    [Console]::Write('matching')
}else{[Console]::Write('occupied')}"#;
    let output = command
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("CVB_PROFILE", profile)
        .env("CVB_PORT", port.to_string())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| "无法检查专用浏览器的配置占用。".to_owned())?;
    match (output.status.success(), output.stdout.as_slice()) {
        (true, b"free") => Ok(ProfileUsage::Available),
        (true, b"matching") => Ok(ProfileUsage::MatchingProxy),
        (true, b"occupied") => Ok(ProfileUsage::Occupied),
        _ => Err("无法检查专用浏览器的配置占用。".to_owned()),
    }
}

#[cfg(target_os = "linux")]
fn profile_usage(profile: &Path, port: u16) -> Result<ProfileUsage, String> {
    use std::os::unix::ffi::OsStrExt;
    let mut match_arg = b"--user-data-dir=".to_vec();
    match_arg.extend_from_slice(profile.as_os_str().as_bytes());
    let proxy_arg = format!("--proxy-server=socks5://127.0.0.1:{port}");
    let processes =
        std::fs::read_dir("/proc").map_err(|_| "无法检查专用浏览器的配置占用。".to_owned())?;
    let mut usage = ProfileUsage::Available;
    for entry in processes.filter_map(Result::ok) {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
        {
            if let Ok(args) = std::fs::read(entry.path().join("cmdline")) {
                let arguments = args.split(|byte| *byte == 0);
                if !arguments.clone().any(|arg| arg == match_arg) {
                    continue;
                }
                if arguments.clone().any(|arg| arg.starts_with(b"--type=")) {
                    if usage == ProfileUsage::Available {
                        usage = ProfileUsage::Occupied;
                    }
                } else if arguments.clone().any(|arg| arg == proxy_arg.as_bytes()) {
                    usage = ProfileUsage::MatchingProxy;
                } else {
                    return Ok(ProfileUsage::Occupied);
                }
            }
        }
    }
    Ok(usage)
}

fn close_browser(child: &mut Child, grace: Duration) {
    if !matches!(child.try_wait(), Ok(None)) {
        return;
    }
    request_browser_close(child.id());
    if !wait_child(child, grace) {
        force_browser_close(child.id());
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(windows)]
fn request_browser_close(pid: u32) {
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM},
        UI::WindowsAndMessaging::{EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE},
    };
    unsafe extern "system" fn close_window(window: HWND, expected: LPARAM) -> i32 {
        let mut owner = 0;
        GetWindowThreadProcessId(window, &mut owner);
        if owner == expected as u32 {
            PostMessageW(window, WM_CLOSE, 0, 0);
        }
        1
    }
    unsafe {
        EnumWindows(Some(close_window), pid as LPARAM);
    }
}

#[cfg(windows)]
fn force_browser_close(pid: u32) {
    if let Some(root) = env::var_os("SystemRoot") {
        let mut command = Command::new(PathBuf::from(root).join(r"System32\taskkill.exe"));
        hidden(&mut command);
        let _ = command
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(target_os = "linux")]
fn request_browser_close(pid: u32) {
    unsafe {
        libc::kill(-(pid as i32), libc::SIGTERM);
    }
}

#[cfg(target_os = "linux")]
fn force_browser_close(pid: u32) {
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_the_existing_profile_when_it_is_available() {
        let folder = Path::new("profiles");
        let profile = available_profile(folder, "Edge", |_| Ok(ProfileUsage::Available)).unwrap();
        assert_eq!(profile, folder.join("Edge"));
    }

    #[test]
    fn skips_live_profiles_even_if_they_point_to_the_same_port() {
        let folder = Path::new("profiles");
        let mut checked = Vec::new();
        let profile = available_profile(folder, "Edge", |path| {
            checked.push(path.to_path_buf());
            Ok(match checked.len() {
                1 => ProfileUsage::Occupied,
                2 => ProfileUsage::MatchingProxy,
                _ => ProfileUsage::Available,
            })
        })
        .unwrap();
        assert_eq!(
            checked,
            [
                folder.join("Edge"),
                folder.join("Edge-2"),
                folder.join("Edge-3")
            ]
        );
        assert_eq!(profile, folder.join("Edge-3"));
    }

    #[test]
    fn forwards_tabs_and_windows_with_the_same_profile_and_proxy() {
        let exe = Path::new("chromium");
        let profile = Path::new("profiles/Edge-2");
        let url = "https://example.invalid/";
        let tab = browser_command(exe, profile, 12345, url, false);
        let window = browser_command(exe, profile, 12345, url, true);
        let tab_args: Vec<_> = tab.get_args().collect();
        let window_args: Vec<_> = window.get_args().collect();
        let mut profile_argument = std::ffi::OsString::from("--user-data-dir=");
        profile_argument.push(profile);
        assert!(tab_args.contains(&profile_argument.as_os_str()));
        assert!(tab_args.contains(&std::ffi::OsStr::new(
            "--proxy-server=socks5://127.0.0.1:12345"
        )));
        assert!(!tab_args.contains(&std::ffi::OsStr::new("--new-tab")));
        let mut expected = tab_args;
        expected.insert(expected.len() - 1, std::ffi::OsStr::new("--new-window"));
        assert_eq!(window_args, expected);
    }
}
