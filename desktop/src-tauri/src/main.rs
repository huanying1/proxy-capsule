#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod transport;

use config::{Bookmark, Profile};
use serde::Serialize;
use std::{
    env,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex, MutexGuard,
    },
    thread::{self, JoinHandle},
};
use tauri::{Manager, State, WindowEvent};
use transport::BrowserRequest;

#[derive(Clone)]
struct Desktop {
    folder: PathBuf,
    runtime: Arc<Mutex<Runtime>>,
    settings_guard: Arc<Mutex<()>>,
}

struct Runtime {
    phase: &'static str,
    message: String,
    active_profile: Option<String>,
    port: Option<u16>,
    session: Option<Session>,
    closing: bool,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            phase: "idle",
            message: "VPN 未连接".to_owned(),
            active_profile: None,
            port: None,
            session: None,
            closing: false,
        }
    }
}

struct Session {
    cancel: Arc<AtomicBool>,
    browser_requests: mpsc::Sender<BrowserRequest>,
    worker: Option<JoinHandle<()>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ViewState {
    phase: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_profile: Option<String>,
    profiles: Vec<Profile>,
    links: Vec<Bookmark>,
    profile_directory: String,
    mihomo_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    links_error: Option<String>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

#[tauri::command]
async fn get_state(state: State<'_, Desktop>) -> Result<ViewState, String> {
    let (phase, message, port, active_profile) = {
        let runtime = lock(&state.runtime);
        (
            runtime.phase,
            runtime.message.clone(),
            runtime.port,
            runtime.active_profile.clone(),
        )
    };
    let (links, links_error) = match config::load_bookmarks(&state.folder) {
        Ok(links) => (links, None),
        Err(error) => (Vec::new(), Some(error)),
    };
    let (settings, mut profile_error) = match config::load_settings(&state.folder) {
        Ok(settings) => (settings, None),
        Err(error) => (config::Settings::default(), Some(error)),
    };
    let profiles = match transport::profiles(&settings) {
        Ok(profiles) => profiles,
        Err(error) => {
            if profile_error.is_none() {
                profile_error = Some(error);
            }
            Vec::new()
        }
    };
    Ok(ViewState {
        phase,
        message,
        port,
        active_profile,
        profiles,
        links,
        profile_directory: settings.profile_directory,
        mihomo_path: settings.mihomo_path,
        profile_error,
        links_error,
    })
}

#[tauri::command]
async fn choose_profile(state: State<'_, Desktop>) -> Result<Option<String>, String> {
    let directory = config::load_settings(&state.folder)
        .unwrap_or_default()
        .profile_directory;
    tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = rfd::FileDialog::new().set_title("选择 VPN 配置");
        if PathBuf::from(&directory).is_dir() {
            dialog = dialog.set_directory(directory);
        }
        dialog
            .add_filter("VPN 配置", &["ovpn", "yaml", "yml"])
            .pick_file()
            .map(|path| path.to_string_lossy().into_owned())
    })
    .await
    .map_err(|_| "无法打开配置文件选择窗口。".to_owned())
}

#[tauri::command]
async fn choose_directory(state: State<'_, Desktop>) -> Result<Option<String>, String> {
    let directory = config::load_settings(&state.folder)
        .unwrap_or_default()
        .profile_directory;
    tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = rfd::FileDialog::new().set_title("选择 VPN 配置文件夹");
        if PathBuf::from(&directory).is_dir() {
            dialog = dialog.set_directory(directory);
        }
        dialog
            .pick_folder()
            .map(|path| path.to_string_lossy().into_owned())
    })
    .await
    .map_err(|_| "无法打开目录选择窗口。".to_owned())
}

#[tauri::command]
async fn choose_mihomo() -> Option<String> {
    tauri::async_runtime::spawn_blocking(|| {
        let dialog = rfd::FileDialog::new().set_title("选择 Mihomo 可执行文件");
        #[cfg(windows)]
        let dialog = dialog.add_filter("Windows 可执行文件", &["exe"]);
        dialog
            .pick_file()
            .map(|path| path.to_string_lossy().into_owned())
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
fn set_profile_directory(state: State<'_, Desktop>, path: String) -> Result<(), String> {
    let path = config::validate_setting(&path, true)?;
    let _guard = lock(&state.settings_guard);
    let mut settings = config::load_settings(&state.folder)?;
    settings.profile_directory = path;
    config::store_settings(&state.folder, &settings)
}

#[tauri::command]
fn set_mihomo_path(state: State<'_, Desktop>, path: String) -> Result<(), String> {
    let path = config::validate_setting(&path, false)?;
    let _guard = lock(&state.settings_guard);
    let mut settings = config::load_settings(&state.folder)?;
    settings.mihomo_path = path;
    config::store_settings(&state.folder, &settings)
}

fn browser_request(url: &str, new_window: bool) -> Result<BrowserRequest, String> {
    Ok(BrowserRequest {
        url: config::normalize_url(url, true)?,
        new_window,
    })
}

fn start_session(
    state: &Desktop,
    profile: Option<&str>,
    url: Option<&str>,
    new_window: bool,
) -> Result<(), String> {
    let profile = config::select_profile(profile)?;
    let settings = config::load_settings(&state.folder)?;
    let active_profile = profile
        .as_ref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned());
    let initial_page = url
        .map(|value| browser_request(value, new_window))
        .transpose()?;
    let mut runtime = lock(&state.runtime);
    if runtime.closing || runtime.session.is_some() {
        return Err("此窗口已有 VPN 会话。".to_owned());
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let worker_cancel = cancel.clone();
    let (browser_requests, received_pages) = mpsc::channel();
    let desk = state.clone();
    let worker = thread::Builder::new()
        .name("company-vpn-session".to_owned())
        .spawn(move || {
            let report = |phase, message: &str, port| {
                let mut runtime = lock(&desk.runtime);
                if !worker_cancel.load(Ordering::Acquire) {
                    runtime.phase = phase;
                    runtime.message = message.to_owned();
                    runtime.port = port;
                }
            };
            let result = transport::run_session(
                &desk.folder,
                profile,
                settings,
                initial_page,
                received_pages,
                &worker_cancel,
                report,
            );
            let mut runtime = lock(&desk.runtime);
            runtime.port = None;
            runtime.active_profile = None;
            runtime.session = None;
            match result {
                Ok(()) => {
                    runtime.phase = "idle";
                    runtime.message = "已断开 VPN".to_owned();
                }
                Err(error) => {
                    runtime.phase = "error";
                    runtime.message = error;
                }
            }
        })
        .map_err(|_| "无法启动 VPN 工作线程。".to_owned())?;
    runtime.phase = "connecting";
    runtime.message = "正在准备 VPN 连接…".to_owned();
    runtime.active_profile = active_profile;
    runtime.session = Some(Session {
        cancel,
        browser_requests,
        worker: Some(worker),
    });
    Ok(())
}

#[tauri::command]
fn connect(
    state: State<'_, Desktop>,
    profile: Option<String>,
    url: Option<String>,
    new_window: Option<bool>,
) -> Result<(), String> {
    start_session(
        &state,
        profile.as_deref(),
        url.as_deref(),
        new_window.unwrap_or(false),
    )
}

#[tauri::command]
fn open_url(state: State<'_, Desktop>, url: String, new_window: Option<bool>) -> Result<(), String> {
    let request = browser_request(&url, new_window.unwrap_or(false))?;
    let runtime = lock(&state.runtime);
    let session = runtime
        .session
        .as_ref()
        .filter(|session| runtime.phase == "ready" && !session.cancel.load(Ordering::Acquire))
        .ok_or_else(|| "请先连接 VPN，再打开网页。".to_owned())?;
    session
        .browser_requests
        .send(request)
        .map_err(|_| "VPN 已断开，请重新连接。".to_owned())
}

fn request_disconnect(runtime: &mut Runtime) {
    if let Some(session) = &runtime.session {
        runtime.phase = "connecting";
        runtime.message = "正在断开 VPN…".to_owned();
        runtime.port = None;
        session.cancel.store(true, Ordering::Release);
    }
}

#[tauri::command]
fn disconnect(state: State<'_, Desktop>) {
    request_disconnect(&mut lock(&state.runtime));
}

#[tauri::command]
fn save_link(state: State<'_, Desktop>, name: String, url: String) -> Result<(), String> {
    let url = config::normalize_url(&url, false)?;
    let name = if name.trim().is_empty() {
        url::Url::parse(&url)
            .ok()
            .and_then(|address| address.host_str().map(str::to_owned))
            .unwrap_or_else(|| url.clone())
    } else {
        name.trim().to_owned()
    };
    let _guard = lock(&state.settings_guard);
    let mut links = config::load_bookmarks(&state.folder)?;
    if let Some(link) = links.iter_mut().find(|link| link.url == url) {
        link.name = name;
    } else {
        links.push(Bookmark { name, url });
    }
    config::store_bookmarks(&state.folder, &links)
}

#[tauri::command]
fn remove_link(state: State<'_, Desktop>, url: String) -> Result<(), String> {
    let _guard = lock(&state.settings_guard);
    let mut links = config::load_bookmarks(&state.folder)?;
    links.retain(|link| link.url != url);
    config::store_bookmarks(&state.folder, &links)
}

#[derive(Default)]
struct Launch {
    connect: bool,
    profile: Option<String>,
    url: Option<String>,
}

fn launch_args() -> Result<Launch, String> {
    let mut launch = Launch::default();
    let mut args = env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--connect" => launch.connect = true,
            "--profile" => {
                launch.profile = Some(args.next().ok_or("请提供 --profile 的 .ovpn 路径。")?)
            }
            "--url" => {
                launch.connect = true;
                launch.url = Some(args.next().ok_or("请提供 --url 的网址。")?);
            }
            _ => return Err("参数无效。可使用 --connect、--profile 和 --url。".to_owned()),
        }
    }
    if launch.profile.is_some() && !launch.connect {
        return Err("指定 --profile 时，请同时使用 --connect 或 --url。".to_owned());
    }
    Ok(launch)
}

fn show_error(message: &str) {
    let _ = rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("Proxy Capsule")
        .set_description(message)
        .show();
}

fn main() {
    let result = launch_args().and_then(|launch| {
        let folder = config::app_directory()?;
        let guard = config::lock_application(&folder)?;
        Ok((launch, folder, guard))
    });
    let (launch, folder, _instance_guard) = match result {
        Ok(result) => result,
        Err(error) => {
            show_error(&error);
            return;
        }
    };
    let state = Desktop {
        folder,
        runtime: Arc::new(Mutex::new(Runtime::default())),
        settings_guard: Arc::new(Mutex::new(())),
    };
    let startup = state.clone();
    let app = tauri::Builder::default()
        .manage(state)
        .setup(move |_| {
            if launch.connect {
                if let Err(error) = start_session(
                    &startup,
                    launch.profile.as_deref(),
                    Some(launch.url.as_deref().unwrap_or("about:blank")),
                    false,
                ) {
                    let mut runtime = lock(&startup.runtime);
                    runtime.phase = "error";
                    runtime.message = error;
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<Desktop>();
                let mut runtime = lock(&state.runtime);
                if runtime.session.is_none() && !runtime.closing {
                    return;
                }
                api.prevent_close();
                if runtime.closing {
                    return;
                }
                runtime.closing = true;
                request_disconnect(&mut runtime);
                let worker = runtime
                    .session
                    .as_mut()
                    .and_then(|session| session.worker.take());
                let app = window.app_handle().clone();
                thread::spawn(move || {
                    if let Some(worker) = worker {
                        let _ = worker.join();
                    }
                    app.exit(0);
                });
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            choose_profile,
            choose_directory,
            choose_mihomo,
            set_profile_directory,
            set_mihomo_path,
            connect,
            open_url,
            disconnect,
            save_link,
            remove_link
        ]);
    if app.run(tauri::generate_context!()).is_err() {
        show_error("桌面窗口启动失败，请检查 Microsoft Edge WebView2 Runtime。");
    }
}
