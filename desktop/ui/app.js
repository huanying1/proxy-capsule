"use strict";

const ui = {
  status: document.getElementById("connection-status"),
  statusLabel: document.getElementById("connection-label"),
  statusDetail: document.getElementById("connection-detail"),
  routeEndpoint: document.getElementById("route-endpoint"),
  routeProfile: document.getElementById("route-profile"),
  profileList: document.getElementById("profile-list"),
  profilePreview: document.getElementById("selected-profile"),
  profileChooser: document.getElementById("choose-profile"),
  profileRefresh: document.getElementById("refresh-profiles"),
  directoryBlock: document.getElementById("profile-directory-block"),
  profileDirectory: document.getElementById("profile-directory"),
  profileDirectoryEdit: document.getElementById("edit-profile-directory"),
  dropZone: document.getElementById("drop-zone"),
  connectionForm: document.getElementById("connection-form"),
  temporaryUrl: document.getElementById("temporary-url"),
  connectionError: document.getElementById("connection-error"),
  connect: document.getElementById("connect"),
  openNewWindow: document.getElementById("open-new-window"),
  disconnect: document.getElementById("disconnect"),
  bookmarkForm: document.getElementById("bookmark-form"),
  bookmarkUrl: document.getElementById("bookmark-url"),
  bookmarkName: document.getElementById("bookmark-name"),
  bookmarkError: document.getElementById("bookmark-error"),
  bookmarkSave: document.getElementById("save-bookmark"),
  bookmarkList: document.getElementById("bookmark-list"),
  bookmarkCount: document.getElementById("bookmark-count"),
  bookmarkEmpty: document.getElementById("bookmark-empty"),
  settingsDialog: document.getElementById("settings-dialog"),
  settingsForm: document.getElementById("settings-form"),
  settingsOpen: document.getElementById("open-settings"),
  settingsClose: document.getElementById("close-settings"),
  settingsDirectory: document.getElementById("settings-directory"),
  settingsMihomo: document.getElementById("settings-mihomo"),
  settingsChooseDirectory: document.getElementById("choose-directory"),
  settingsChooseMihomo: document.getElementById("choose-mihomo"),
  settingsSave: document.getElementById("save-settings"),
  settingsError: document.getElementById("settings-error"),
};

const tauri = window.__TAURI__;
const invoke = tauri?.core?.invoke;
const phaseText = { idle: "未连接", connecting: "正在连接", ready: "已连接", error: "连接异常" };
let state = { phase: "idle", message: "", profiles: [], links: [] };
let selectedPath = "";
let selectedFile;
let pendingConnection = false;
let pendingDisconnect = false;
let pendingBookmark = false;
let pendingChooser = false;
let pendingSettings = false;
let profileSignature = "";
let bookmarkSignature = "";
let refreshPromise;
let pollId;

function setText(node, value) {
  if (node.textContent !== value) node.textContent = value;
}

function showNotice(node, message = "") {
  setText(node, message);
  node.hidden = !message;
}

function errorText(error) {
  if (typeof error === "string" && error.trim()) return error;
  if (typeof error?.message === "string" && error.message.trim()) return error.message;
  return "操作未完成，请再试一次。";
}

function normalizeUrl(value, allowBlank = false) {
  const text = value.trim();
  if (!text) {
    if (allowBlank) return "about:blank";
    throw new Error("请输入要保存的网页地址。");
  }
  try {
    const explicitScheme = /^[a-z][a-z\d+.-]*:\/\//i.test(text);
    const url = new URL(explicitScheme ? text : `https://${text}`);
    if (!["https:", "http:"].includes(url.protocol) || url.username || url.password) throw new Error();
    return url.href;
  } catch {
    throw new Error("请输入有效的 HTTP 或 HTTPS 网址，例如 https://intranet.example.org/。");
  }
}

function showConnection() {
  const pending = pendingConnection && state.phase === "idle";
  const phase = pending || pendingDisconnect ? "connecting" : state.phase;
  const label = pendingDisconnect ? "正在断开" : (phaseText[phase] || phaseText.error);
  const connectedDetail = state.message && state.message !== "VPN 已连接"
    ? state.message
    : "专用浏览器通过本地回环代理访问网页。";
  const detail = pendingDisconnect
    ? "正在关闭本次专用浏览器和代理"
    : phase === "ready"
      ? connectedDetail
      : state.message || (pending ? "正在启动独立 VPN" : phase === "idle" ? "连接后打开专用浏览器。" : "正在读取连接状态");
  ui.status.dataset.phase = phase;
  setText(ui.statusLabel, label);
  setText(ui.statusDetail, detail === label && state.activeProfile ? state.activeProfile : detail);
  setText(ui.routeEndpoint, phase === "ready" && state.port ? `127.0.0.1:${state.port}` : "未分配端口");
}

function updateControls() {
  const blocked = !invoke || pendingDisconnect || pendingConnection || state.phase === "connecting";
  const editingProfile = !blocked && state.phase !== "ready" && !pendingChooser;
  ui.profileList.disabled = !editingProfile;
  ui.profileChooser.disabled = !editingProfile;
  ui.profileRefresh.disabled = !editingProfile;
  ui.profileDirectoryEdit.disabled = !invoke;
  ui.connect.disabled = blocked;
  ui.openNewWindow.disabled = blocked;
  ui.disconnect.disabled = !invoke || pendingDisconnect || !["ready", "connecting"].includes(state.phase);
  ui.bookmarkSave.disabled = !invoke || pendingBookmark;
  ui.settingsOpen.disabled = !invoke;
  ui.settingsSave.disabled = pendingSettings;
  ui.settingsChooseDirectory.disabled = pendingSettings;
  ui.settingsChooseMihomo.disabled = pendingSettings;
  ui.connectionForm.setAttribute("aria-busy", String(pendingConnection || pendingDisconnect || state.phase === "connecting"));
  setText(ui.connect, state.phase === "ready" ? "打开标签页" : "连接并打开");
  for (const button of ui.bookmarkList.querySelectorAll(".bookmark-open")) button.disabled = blocked;
  for (const button of ui.bookmarkList.querySelectorAll(".bookmark-remove")) button.disabled = !invoke || pendingBookmark;
}

function profileKind(profile) {
  const format = profile?.format?.toLowerCase();
  if (format === "yaml" || format === "clash" || /\.ya?ml$/i.test(profile?.path || "")) return "YAML";
  if (format === "ovpn" || format === "openvpn" || /\.ovpn$/i.test(profile?.path || "")) return "OpenVPN";
  return "";
}

function showProfiles() {
  const profiles = state.profiles || [];
  const custom = selectedFile && !profiles.some(profile => profile.path === selectedFile.path) ? selectedFile : undefined;
  const offered = custom ? [custom, ...profiles] : profiles;
  const signature = JSON.stringify(offered);
  if (profileSignature !== signature) {
    profileSignature = signature;
    ui.profileList.replaceChildren(new Option("自动使用最新配置", ""));
    for (const profile of offered) ui.profileList.append(new Option(profile.name, profile.path));
  }
  ui.profileList.value = selectedPath;
  const profile = selectedPath ? offered.find(item => item.path === selectedPath) : profiles[0];
  const active = state.phase === "ready" || state.phase === "connecting";
  const caption = active && state.activeProfile ? state.activeProfile : profile?.name;
  const kind = profileKind(active && state.activeProfile ? {path: state.activeProfile} : profile);
  setText(ui.profilePreview, caption
    ? (kind ? `${caption} · ${kind}` : caption)
    : invoke ? "支持 .ovpn、.yaml 和 .yml" : "请从桌面应用选择本地文件");
  setText(ui.routeProfile, caption || "未选择配置");
  ui.routeProfile.title = caption || "";
  const directory = state.profileDirectory || "";
  ui.directoryBlock.hidden = !directory;
  setText(ui.profileDirectory, directory);
  ui.profileDirectory.title = directory;
}

function chooseFilePath(path) {
  if (typeof path !== "string" || !profileKind({ path })) {
    showNotice(ui.connectionError, "请选择一个 .ovpn、.yaml 或 .yml 配置文件。");
    return;
  }
  selectedPath = path;
  selectedFile = { path, name: path.split(/[\\/]/).pop() || path };
  showNotice(ui.connectionError);
  showProfiles();
}

function showBookmarks() {
  const links = state.links || [];
  const signature = JSON.stringify(links);
  if (bookmarkSignature === signature) return;
  bookmarkSignature = signature;
  ui.bookmarkCount.hidden = !links.length;
  setText(ui.bookmarkCount, `${links.length} 个`);
  ui.bookmarkEmpty.hidden = Boolean(links.length);
  const items = document.createDocumentFragment();
  for (const link of links) {
    const item = document.createElement("li");
    item.className = "bookmark-item";

    const open = document.createElement("button");
    open.type = "button";
    open.className = "bookmark-open";
    open.title = link.url;
    const name = document.createElement("span");
    name.className = "bookmark-name";
    name.textContent = link.name || link.url;
    const address = document.createElement("span");
    address.className = "bookmark-address";
    address.textContent = link.url;
    const description = document.createElement("span");
    description.className = "bookmark-description";
    description.append(name, address);
    const action = document.createElement("span");
    action.className = "bookmark-action";
    action.textContent = "打开";
    action.setAttribute("aria-hidden", "true");
    open.append(description, action);
    open.addEventListener("click", () => navigate(link.url, ui.bookmarkError));

    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "bookmark-remove";
    remove.textContent = "移除";
    remove.setAttribute("aria-label", `移除 ${link.name || link.url}`);
    remove.addEventListener("click", () => removeBookmark(link.url));

    item.append(open, remove);
    items.append(item);
  }
  ui.bookmarkList.replaceChildren(items);
}

function render() {
  showConnection();
  showProfiles();
  showBookmarks();
  updateControls();
}

function schedulePoll() {
  window.clearTimeout(pollId);
  if (invoke && (pendingConnection || pendingDisconnect || ["connecting", "ready"].includes(state.phase))) {
    pollId = window.setTimeout(() => refresh(), 1000);
  }
}

function refresh(showError = false) {
  if (!invoke) return Promise.resolve();
  if (!refreshPromise) {
    refreshPromise = invoke("get_state")
      .then(next => { state = next; render(); })
      .catch(error => {
        if (showError) showNotice(ui.connectionError, errorText(error));
      })
      .finally(() => { refreshPromise = undefined; schedulePoll(); });
  }
  return refreshPromise;
}

async function refreshAfterAction() {
  if (refreshPromise) await refreshPromise;
  await refresh(true);
}

async function navigate(value, notice, newWindow = false) {
  if (!invoke || pendingConnection || pendingDisconnect || state.phase === "connecting") return;
  showNotice(notice);
  let url;
  try {
    url = normalizeUrl(value, notice === ui.connectionError);
  } catch (error) {
    if (notice === ui.connectionError) {
      ui.temporaryUrl.setAttribute("aria-invalid", "true");
      ui.temporaryUrl.focus();
    }
    showNotice(notice, errorText(error));
    return;
  }
  const ready = state.phase === "ready";
  pendingConnection = true;
  render();
  schedulePoll();
  try {
    if (ready) await invoke("open_url", { url, newWindow });
    else await invoke("connect", { profile: selectedPath || null, url, newWindow });
  } catch (error) {
    if (!pendingDisconnect) showNotice(notice, errorText(error));
  } finally {
    pendingConnection = false;
    await refreshAfterAction();
    render();
  }
}

async function removeBookmark(url) {
  if (!invoke || pendingBookmark) return;
  pendingBookmark = true;
  showNotice(ui.bookmarkError);
  updateControls();
  try {
    await invoke("remove_link", { url });
    await refreshAfterAction();
    ui.bookmarkUrl.focus();
  } catch (error) {
    showNotice(ui.bookmarkError, errorText(error));
  } finally {
    pendingBookmark = false;
    render();
  }
}

ui.profileList.addEventListener("change", () => {
  selectedPath = ui.profileList.value;
  if (selectedFile?.path !== selectedPath) selectedFile = undefined;
  showProfiles();
});

ui.profileRefresh.addEventListener("click", async () => {
  showNotice(ui.connectionError);
  await refreshAfterAction();
});

ui.profileChooser.addEventListener("click", async () => {
  if (!invoke || pendingChooser) return;
  pendingChooser = true;
  updateControls();
  try {
    const path = await invoke("choose_profile");
    if (path) chooseFilePath(path);
  } catch (error) {
    showNotice(ui.connectionError, errorText(error));
  } finally {
    pendingChooser = false;
    updateControls();
  }
});

ui.temporaryUrl.addEventListener("input", () => {
  ui.temporaryUrl.removeAttribute("aria-invalid");
  showNotice(ui.connectionError);
});
ui.connectionForm.addEventListener("submit", event => {
  event.preventDefault();
  navigate(ui.temporaryUrl.value, ui.connectionError);
});
ui.openNewWindow.addEventListener("click", () => {
  navigate(ui.temporaryUrl.value, ui.connectionError, true);
});
ui.disconnect.addEventListener("click", async () => {
  if (!invoke || pendingDisconnect) return;
  showNotice(ui.connectionError);
  pendingDisconnect = true;
  render();
  try {
    await invoke("disconnect");
  } catch (error) {
    showNotice(ui.connectionError, errorText(error));
  } finally {
    pendingDisconnect = false;
    await refreshAfterAction();
    render();
  }
});

ui.bookmarkUrl.addEventListener("input", () => {
  ui.bookmarkUrl.removeAttribute("aria-invalid");
  showNotice(ui.bookmarkError);
});
ui.bookmarkForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (!invoke || pendingBookmark) return;
  showNotice(ui.bookmarkError);
  let url;
  try {
    url = normalizeUrl(ui.bookmarkUrl.value);
  } catch (error) {
    ui.bookmarkUrl.setAttribute("aria-invalid", "true");
    showNotice(ui.bookmarkError, errorText(error));
    ui.bookmarkUrl.focus();
    return;
  }
  pendingBookmark = true;
  updateControls();
  try {
    await invoke("save_link", { name: ui.bookmarkName.value.trim(), url });
    ui.bookmarkForm.reset();
    await refreshAfterAction();
    ui.bookmarkUrl.focus();
  } catch (error) {
    showNotice(ui.bookmarkError, errorText(error));
  } finally {
    pendingBookmark = false;
    render();
  }
});

ui.settingsOpen.addEventListener("click", () => {
  ui.settingsDirectory.value = state.profileDirectory || "";
  ui.settingsMihomo.value = state.mihomoPath || "";
  showNotice(ui.settingsError);
  ui.settingsDialog.showModal();
});

ui.profileDirectoryEdit.addEventListener("click", () => {
  ui.settingsOpen.click();
  ui.settingsDirectory.focus();
});

ui.settingsClose.addEventListener("click", () => {
  if (!pendingSettings) ui.settingsDialog.close();
});

ui.settingsDialog.addEventListener("cancel", event => {
  if (pendingSettings) event.preventDefault();
});

for (const [command, button, input] of [
  ["choose_directory", ui.settingsChooseDirectory, ui.settingsDirectory],
  ["choose_mihomo", ui.settingsChooseMihomo, ui.settingsMihomo],
]) {
  button.addEventListener("click", async () => {
    if (pendingSettings) return;
    pendingSettings = true;
    updateControls();
    showNotice(ui.settingsError);
    try {
      const path = await invoke(command);
      if (path) input.value = path;
    } catch (error) {
      showNotice(ui.settingsError, errorText(error));
    } finally {
      pendingSettings = false;
      updateControls();
    }
  });
}

ui.settingsForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (pendingSettings) return;
  const directory = ui.settingsDirectory.value.trim();
  const mihomo = ui.settingsMihomo.value.trim();
  showNotice(ui.settingsError);
  if (!directory) {
    showNotice(ui.settingsError, "请选择或输入配置目录。");
    ui.settingsDirectory.focus();
    return;
  }
  pendingSettings = true;
  updateControls();
  try {
    if (mihomo !== (state.mihomoPath || "")) await invoke("set_mihomo_path", { path: mihomo });
    if (directory !== state.profileDirectory) {
      await invoke("set_profile_directory", { path: directory });
      selectedPath = "";
      selectedFile = undefined;
    }
    ui.settingsDialog.close();
  } catch (error) {
    showNotice(ui.settingsError, errorText(error));
  } finally {
    pendingSettings = false;
    await refreshAfterAction();
    render();
  }
});

for (const type of ["dragover", "drop"]) window.addEventListener(type, event => event.preventDefault());

if (tauri?.webview?.getCurrentWebview) {
  tauri.webview.getCurrentWebview().onDragDropEvent(({ payload }) => {
    const canChoose = !ui.profileList.disabled;
    if (canChoose && ["enter", "over"].includes(payload.type)) {
      ui.dropZone.classList.add("is-dragging");
    } else {
      ui.dropZone.classList.remove("is-dragging");
    }
    if (canChoose && payload.type === "drop") {
      if (payload.paths.length === 1) chooseFilePath(payload.paths[0]);
      else showNotice(ui.connectionError, "每次拖入一个 VPN 配置文件。");
    }
  }).catch(() => { /* The file picker remains available. */ });
}

if (!invoke) state.message = "请从桌面应用打开此页面";
render();
refresh(true);
