"use strict";

const $ = id => document.getElementById(id);
const paths = {
  stack: "M12 3 2 8l10 5 10-5zM2 12l10 5 10-5M2 16l10 5 10-5",
  users: "M3 20v-2a5 5 0 0 1 5-5h3a5 5 0 0 1 5 5v2M13 7a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0M16 4q6 3.5 0 7m2 3q4 1 3 6",
  arrow: "M4 12h16m-6-6 6 6-6 6",
  refresh: "M20 5v6h-6m6 0a8 8 0 1 0-1.6 6",
  plus: "M5 12h14M12 5v14",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0Zm-2 5 6 6",
  logout: "M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5",
  history: "M3 4v6h6m-6 0a9 9 0 1 1 1 7m8-10v5l3 2",
  lock: "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 4v3",
  copy: "M8 8h12v13H8zM4 16H3V3h12v1",
  server: "M3 4h18v6H3zM3 14h18v6H3zM7 7h1m-1 10h1",
  next: "m9 6 6 6-6 6",
};

function node(tag, className = "", text = "") {
  const element = document.createElement(tag);
  element.className = className;
  element.textContent = text;
  return element;
}

function icon(name, target = node("i")) {
  target.setAttribute("aria-hidden", "true");
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  const path = document.createElementNS(svg.namespaceURI, "path");
  path.setAttribute("d", paths[name]);
  svg.append(path);
  target.replaceChildren(svg);
  return target;
}
document.querySelectorAll("[data-icon]").forEach(el => icon(el.dataset.icon, el));

let proxy = false;
let credentialTimeout;
let token = "", page = "configs", kind = "config", selected;
let payload, timeout, toastTimer, action, loading = false;
let session = new AbortController();
let historyRequest = 0;
const date = value => new Date(value + "Z").toLocaleString(undefined,
  {month:"short", day:"numeric", year:"numeric", hour:"numeric", minute:"2-digit"});

function toast(text) {
  $("message").textContent = text;
  $("message").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $("message").hidden = true, 5000);
}

function idle() {
  clearTimeout(timeout);
  if (token || (proxy && payload)) {
    timeout = setTimeout(() => {
      signOut();
      if (proxy) toast("Session locked. Reload to sign in again.");
    }, 15 * 60 * 1000);
  }
}
document.addEventListener("keydown", idle);
document.addEventListener("pointerdown", idle);
window.addEventListener("pagehide", signOut);

function signOut() {
  session.abort();
  session = new AbortController();
  token = "";
  selected = payload = action = null;
  historyRequest++;
  clearTimeout(timeout);
  $("modal").close();
  $("qr").width = 0;
  $("actionError").textContent = "";
  $("workspace").hidden = $("logout").hidden = document.querySelector("nav").hidden = true;
  $("login").hidden = proxy;
  $("issued").value = $("key").value = $("query").value = $("name").value = "";
  $("list").replaceChildren();
  $("versions").replaceChildren();
  $("selected").textContent = $("description").textContent = $("loginError").textContent = "";
  $("message").hidden = true;
  $("key").focus();
}

async function api(url, data, etag) {
  const headers = proxy ? {"X-Rtabby-Request":"admin"} : {Authorization: "Bearer " + token};
  if (etag) headers["If-Match"] = etag;
  if (data) headers["Content-Type"] = "application/json";
  const response = await fetch("api/" + url, {
    headers, method: data ? "POST" : "GET",
    body: data ? JSON.stringify(data) : undefined,
    cache: "no-store", credentials: proxy ? "same-origin" : "omit", redirect: "error", signal: session.signal,
  });
  if (proxy && response.status === 401) {signOut();toast("Admin group access required. Sign in again.");throw Error("Access denied");}
  if (response.status === 401) {
    signOut();
    $("loginError").textContent = "Check your administrator token.";
    throw Error("Sign in again.");
  }
  if (response.status === 404 && url.endsWith("/qr")) throw Error("QR unavailable. Refresh Users and check the account status.");
  if (response.status === 412) throw Error("A newer revision exists. Cancel and refresh before restoring.");
  if (!response.ok) throw Error("The server could not complete this request (" + response.status + ").");
  return response.status === 204 ? null : response.json();
}

function button(label, fn) {
  const el = node("button", "", label);
  el.type = "button";
  el.onclick = fn;
  return el;
}

function info(title, detail, cls = "info") {
  const box = node("div", cls);
  box.append(node("b", "", title), node("small", "", detail));
  return box;
}

function configRow(item) {
  const row = button("", () => {
    selected = item;
    render();
    if (matchMedia("(max-width: 880px)").matches) $("inspector").scrollIntoView();
  });
  row.className = "entry";
  row.setAttribute("aria-pressed", item.id === selected?.id);
  const mark = node("span", "mark");
  mark.append(icon("server"));
  const meta = node("div", "meta");
  meta.append(node("span", "badge", "Rev " + item.revision), node("small", "", date(item.modified_at)));
  row.append(mark, info(item.name, (item.owner || "Unassigned") + " · #" + item.id), meta, icon("next"));
  return row;
}

function userRow(user) {
  const row = node("div", "entry account");
  row.append(node("span", "mark", user.name.slice(0, 1).toUpperCase()),
    info(user.name, (user.username ? user.username + " · " : "") + user.source + " · " + user.configs + (user.configs === 1 ? " configuration" : " configurations")));
  if (user.qrPending) {
    row.querySelector(".info").append(node("small", "", "QR unavailable. Sync once with an existing token, then refresh. For a new directory user, issue a token first."));
  }
  if (user.id) {
    const path = "users/" + user.id;
    const label = user.enabled ? "Suspend" : "Enable";
    row.append(node("span", "badge " + (user.enabled ? "current" : "disabled"), user.enabled ? "Active" : "Suspended"));
    if (user.enabled) row.append(
      button("Rotate token", () => promptAction("Rotate token", "The current token for " + user.name +
        " will stop working immediately. Their configurations will stay in place.", () => api(path + "/rotate", {}))));
    if (!user.username) row.append(
      button(label, () => promptAction(label, label + " sync access for " + user.name + "? Their configurations and backups will be kept.",
        () => api(path + "/access", {enabled: !user.enabled}))));
  } else row.append(node("span", "badge", "External"));
  if (user.qrRef) {
    const show = button("Show QR", () => promptAction("Show QR",
      "Anyone who scans this code can sync as " + user.name + ". Only show it in private. Existing devices will stay connected.",
      () => api("users/" + user.qrRef + "/qr", {})));
    show.className = "show-qr";
    row.querySelector(".badge").after(show);
  }
  return row;
}

function render() {
  const configs = page === "configs";
  const query = $("query").value.toLowerCase().trim();
  const rows = payload[page].filter(item =>
    [item.name, item.owner, item.source, configs ? "#" + item.id : ""].join(" ").toLowerCase().includes(query));
  if (!configs) rows.sort((a, b) => a.name.localeCompare(b.name));
  if (configs) selected = rows.find(row => row.id === selected?.id) || rows[0];
  $("count").textContent = rows.length + " of " + payload[page].length;
  $("inspector").hidden = !configs || !selected;
  $("layout").classList.toggle("full", $("inspector").hidden);
  $("list").replaceChildren(...rows.map(configs ? configRow : userRow));
  if (!rows.length) $("list").append(node("p", "empty", query ? "No matches. Try another search." :
    configs ? "Configurations will appear here after users create them in Tabby." : "Create a user to grant sync access."));
  historyRequest++;
  if (!$("inspector").hidden) loadHistory();
}

function switchPage(value) {
  page = value;
  $("query").value = "";
  $("query").placeholder = value === "configs" ? "Search by name, owner or ID" : "Search users";
  $("heading").textContent = value === "configs" ? "Configurations" : "Users";
  for (const id of ["configs", "users"]) $(id).setAttribute("aria-pressed", id === value);
  render();
}

async function loadHistory() {
  const seq = ++historyRequest;
  const item = selected;
  const path = "configs/" + item.id + "/history/" + kind;
  const list = $("versions");
  $("selected").textContent = item.name + " · #" + item.id;
  for (const id of ["config", "settings"]) $(id).setAttribute("aria-pressed", id === kind);
  list.replaceChildren(node("p", "empty", "Loading history…"));
  try {
    const result = await api(path);
    if (seq !== historyRequest) return;
    const live = node("div", "version");
    live.append(info("Revision " + result.revision, kind === "config" ? "Tabby configuration" : "Flutabby settings"),
      node("span", "badge current", "Current"));
    list.replaceChildren(live);
    for (const backup of result.backups) {
      const row = node("div", "version");
      row.append(info("Revision " + backup.revision, date(backup.saved_at)),
        button("Restore", () => promptAction("Restore revision " + backup.revision,
          "Restore " + (kind === "config" ? "the Tabby configuration" : "Flutabby settings") + " for " +
          item.name + " (#" + item.id + ")? Revision " + result.revision + " will be saved as a backup.",
          async () => { await api(path + "/" + backup.revision + "/restore", {}, result.etag); })));
      list.append(row);
    }
    if (kind === "config" && item.revision !== result.revision) {
      item.revision = result.revision;
      const badge = document.querySelector('.entry[aria-pressed=true] .badge');
      if (badge) badge.textContent = "Rev " + result.revision;
    }
    if (!result.backups.length) list.append(node("p", "empty", "The next save will create the first backup."));
  } catch (error) {
    if (seq === historyRequest) list.replaceChildren(node("p", "empty", error.message));
  }
}

async function refresh(login = false) {
  $("refresh").disabled = true;
  const previous = session;
  try {
    const data = await api("overview");
    if (previous !== session) return;
    payload = data;
    idle();
    $("create").hidden = !data.local;
    $("retention").textContent = "Up to " + data.retention + " backups per document. Restoring creates a new revision.";
    $("version").textContent = "rTabby v" + data.version;
    if (login) {
      $("login").hidden = true;
      $("workspace").hidden = $("logout").hidden = document.querySelector("nav").hidden = false;
      kind = "config";
      switchPage("configs");
    } else render();
  } catch (error) {
    if (previous !== session) return;
    if (login) {
      signOut();
      $("loginError").textContent = "Unable to connect. Check the server and try again.";
      if (proxy) toast("Session expired. Reload to sign in again.");
    } else toast(error.message);
  } finally { $("refresh").disabled = false; }
}

function promptAction(title, description, fn, create = false) {
  action = fn;
  $("modalTitle").textContent = title;
  $("description").textContent = description;
  $("actionError").textContent = "";
  $("name").hidden = $("nameLabel").hidden = !create;
  $("name").required = create;
  $("name").value = "";
  $("credential").hidden = true;
  $("cancel").hidden = false;
  $("confirm").textContent = title;
  $("modal").showModal();
  $(create ? "name" : "cancel").focus();
}

$("action").onsubmit = async event => {
  event.preventDefault();
  if (loading) return;
  if (!action) return $("modal").close();
  if ($("name").required && !$("name").value.trim()) return $("name").focus();
  loading = $("confirm").disabled = $("cancel").disabled = true;
  const previous = session;
  try {
    const result = await action();
    if (previous !== session) return;
    action = null;
    if (result?.qr) {
      $("name").required = false;
      $("name").hidden = $("nameLabel").hidden = $("cancel").hidden = true;
      $("credential").hidden = false;
      $("tokenDetails").hidden = !result.token;
      $("issued").value = result.token || "";
      const canvas = $("qr");
      const size = Math.sqrt(result.qr.length);
      const scale = 8;
      canvas.width = canvas.height = (size + 8) * scale;
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "white";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = "black";
      result.qr.forEach((dark, i) => {
        if (dark) ctx.fillRect((4 + i % size) * scale, (4 + Math.floor(i / size)) * scale, scale, scale);
      });
      $("modalTitle").textContent = result.token ? "Sync token ready" : "Pair another device";
      $("description").textContent = "In Flutabby, open Settings → Synchronization → Set up sync and tap the QR icon beside Token. This view closes in 2 minutes." +
        (result.token && !result.reusable ? " Save the token now. It cannot be shown again." : " You can show the QR code again from Users.");
      $("confirm").textContent = "Done";
      credentialTimeout = setTimeout(() => $("modal").close(), 120000);
      $("actionError").textContent = "";
    } else {
      $("modal").close();
      toast("Changes saved");
    }
    if (!result?.qr || result.token) await refresh();
  } catch (error) {
    if (previous === session) $("actionError").textContent = error.message;
  } finally { loading = $("confirm").disabled = $("cancel").disabled = false; }
};
$("modal").oncancel = event => { if (loading) event.preventDefault(); };
$("modal").onclose = () => { clearTimeout(credentialTimeout); $("qr").width = 0; $("issued").value = ""; action = null; };
$("copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("issued").value);
    $("actionError").textContent = "";
    $("description").textContent = "Token copied. Store it securely.";
  } catch {
    $("issued").select();
    $("actionError").textContent = "Select and copy the token manually.";
  }
};
$("create").onclick = () => promptAction("Create user", "You’ll get a unique sync token to share with this user.",
  () => api("users", {name: $("name").value.trim()}), true);
$("cancel").onclick = () => $("modal").close();
$("configs").onclick = () => switchPage("configs");
$("users").onclick = () => switchPage("users");
$("logout").onclick = () => {
  signOut();
  if (proxy) location.assign("/outpost.goauthentik.io/sign_out");
};
$("refresh").onclick = () => refresh();
$("query").oninput = render;
for (const id of ["config", "settings"]) $(id).onclick = () => { kind = id; loadHistory(); };
$("login").onsubmit = async event => {
  event.preventDefault();
  token = $("key").value;
  $("key").value = "";
  $("loginError").textContent = "";
  $("login").querySelector("button").disabled = true;
  idle();
  await refresh(true);
  $("login").querySelector("button").disabled = false;
};


async function start() {
  const mode = await fetch("mode", {cache: "no-store",redirect:"error"});
  if (!mode.ok) throw Error("Sign-in unavailable");
  proxy = (await mode.json()).proxy;
  if (proxy) {
    await refresh(true);
  } else {
    $("login").hidden = false;
    $("key").focus();
  }
}
start().catch(() => toast("Sign-in unavailable. Reload the page to try again."));
