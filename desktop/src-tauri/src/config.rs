use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
};
use url::Url;

#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub path: String,
    pub name: String,
    #[serde(alias = "modifiedUtc")]
    pub modified: Option<String>,
    pub format: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Bookmark {
    #[serde(alias = "Name")]
    pub name: String,
    #[serde(alias = "Url")]
    pub url: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct StoredBookmark<'a> {
    name: &'a str,
    url: &'a str,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub profile_directory: String,
    pub mihomo_path: String,
}

pub fn app_directory() -> Result<PathBuf, String> {
    let folder = platform_app_directory().ok_or_else(|| "找不到用户配置目录。".to_owned())?;
    fs::create_dir_all(&folder).map_err(|_| "无法创建应用数据目录。".to_owned())?;
    Ok(folder)
}

#[cfg(windows)]
fn platform_app_directory() -> Option<PathBuf> {
    env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|path| {
            let current = path.join("ProxyCapsule");
            let legacy = path.join("CompanyVpnBrowser");
            if current.is_dir() || !legacy.is_dir() {
                current
            } else {
                legacy
            }
        })
}

#[cfg(target_os = "linux")]
fn platform_app_directory() -> Option<PathBuf> {
    env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|path| path.join(".config"))
        })
        .map(|path| path.join("proxy-capsule"))
}

pub fn lock_application(folder: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(folder.join("desktop.lock"))
        .map_err(|_| "无法锁定应用目录。".to_owned())?;
    file.try_lock()
        .map_err(|_| "Proxy Capsule 已经打开，请切回原来的窗口。".to_owned())?;
    Ok(file)
}

fn supported_profile(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|value| {
            ["ovpn", "yaml", "yml"]
                .iter()
                .any(|kind| value.eq_ignore_ascii_case(kind))
        })
}

pub fn load_settings(folder: &Path) -> Result<Settings, String> {
    match fs::read_to_string(folder.join("settings.json")) {
        Ok(json) => serde_json::from_str(json.trim_start_matches('\u{feff}'))
            .map_err(|_| "设置文件无法读取，原文件已保留。".to_owned()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(_) => Err("无法读取设置文件。".to_owned()),
    }
}

pub fn store_settings(folder: &Path, settings: &Settings) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(settings).map_err(|_| "无法保存设置。".to_owned())?;
    write_atomic(folder, "settings.json", &data)
        .map_err(|_| "无法保存设置，原文件已保留。".to_owned())
}

pub fn select_profile(requested: Option<&str>) -> Result<Option<PathBuf>, String> {
    let Some(value) = requested.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let path = PathBuf::from(value);
    if !path.is_absolute() || !supported_profile(&path) || !path.is_file() {
        return Err("请选择本机的 .yaml、.yml 或 .ovpn 文件。".to_owned());
    }
    Ok(Some(path))
}

pub fn validate_setting(path: &str, directory: bool) -> Result<String, String> {
    if path.is_empty() {
        return Ok(String::new());
    }
    let candidate = Path::new(path);
    if !candidate.is_absolute()
        || (directory && !candidate.is_dir())
        || (!directory && !candidate.is_file())
    {
        let message = if directory {
            "请选择存在的配置文件夹。"
        } else {
            "请选择存在的 Mihomo 可执行文件。"
        };
        return Err(message.to_owned());
    }
    Ok(path.to_owned())
}

pub fn normalize_url(value: &str, allow_blank: bool) -> Result<String, String> {
    let text = value.trim();
    if allow_blank && (text.is_empty() || text == "about:blank") {
        return Ok("about:blank".to_owned());
    }
    if text.is_empty() || text.contains(char::is_control) {
        return Err("请输入有效的网址。".to_owned());
    }
    let candidate = if text.contains("://") {
        text.to_owned()
    } else {
        format!("https://{text}")
    };
    let url = Url::parse(&candidate).ok().filter(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && text != "about:blank"
    });
    url.map(|value| value.to_string())
        .ok_or_else(|| "请输入有效的 HTTP 或 HTTPS 网址。".to_owned())
}

pub fn load_bookmarks(folder: &Path) -> Result<Vec<Bookmark>, String> {
    match fs::read_to_string(folder.join("links.json")) {
        Ok(json) => serde_json::from_str::<Vec<Bookmark>>(json.trim_start_matches('\u{feff}'))
            .map_err(|_| "常用网页文件无法读取，原文件已保留。".to_owned()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err("无法读取常用网页。".to_owned()),
    }
}

pub fn store_bookmarks(folder: &Path, links: &[Bookmark]) -> Result<(), String> {
    let entries: Vec<_> = links
        .iter()
        .map(|link| StoredBookmark {
            name: &link.name,
            url: &link.url,
        })
        .collect();
    let data = serde_json::to_vec_pretty(&entries).map_err(|_| "无法保存常用网页。".to_owned())?;
    write_atomic(folder, "links.json", &data)
        .map_err(|_| "无法保存常用网页，原文件已保留。".to_owned())
}

fn write_atomic(folder: &Path, filename: &str, data: &[u8]) -> std::io::Result<()> {
    let temporary = folder.join(format!("{filename}.desktop.{}.tmp", std::process::id()));
    let result =
        fs::write(&temporary, data).and_then(|()| fs::rename(&temporary, folder.join(filename)));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_supported_profiles() {
        for extension in ["YAML", "yml", "ovpn"] {
            assert!(supported_profile(Path::new(&format!(
                "公司 VPN.{extension}"
            ))));
        }
        assert!(!supported_profile(Path::new("公司 VPN.exe")));
    }

    #[test]
    fn applies_the_url_boundary() {
        assert_eq!(
            normalize_url("example.invalid:88/report", false).unwrap(),
            "https://example.invalid:88/report"
        );
        assert_eq!(normalize_url("", true).unwrap(), "about:blank");
        for value in [
            "",
            "about:blank",
            "file:///C:/test",
            "https://user:secret@example.invalid",
        ] {
            assert!(
                normalize_url(value, false).is_err(),
                "unexpected URL acceptance: {value}"
            );
        }
    }

    #[test]
    fn round_trips_legacy_bookmarks_without_changing_the_storage_keys() {
        let folder =
            env::temp_dir().join(format!("company-vpn-bookmark-test-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        fs::write(
            folder.join("links.json"),
            r#"[{"Name":"第一个地址","Url":"https://example.invalid/one"}]"#,
        )
        .unwrap();
        let mut links = load_bookmarks(&folder).unwrap();
        links.push(Bookmark {
            name: "第二个地址".into(),
            url: "https://example.invalid/two".into(),
        });
        store_bookmarks(&folder, &links).unwrap();
        let contents = fs::read_to_string(folder.join("links.json")).unwrap();
        let actual = load_bookmarks(&folder).unwrap();
        assert_eq!(actual.len(), 2);
        assert_eq!(actual[0].name, "第一个地址");
        assert!(contents.contains("\"Name\"") && contents.contains("\"Url\""));
        fs::remove_file(folder.join("links.json")).unwrap();
        fs::remove_dir(folder).unwrap();
    }
}
