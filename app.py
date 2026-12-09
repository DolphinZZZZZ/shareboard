#!/usr/bin/env python3
"""Shared text and attachments. A key is required before the board is shown."""

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote

HOST = os.environ.get("SHAREBOARD_HOST", "127.0.0.1")
PORT = int(os.environ.get("SHAREBOARD_PORT", "8787"))
ROOT = Path(os.environ.get("SHAREBOARD_ROOT", "/var/lib/shareboard"))
FILES = ROOT / "files"
STATE_PATH = ROOT / "state.json"
ACCESS_PATH = ROOT / "access.key"
ACCOUNTS_PATH = ROOT / "access.json"
SESSIONS_PATH = ROOT / "sessions.json"
SECRET_PATH = ROOT / "auth.secret"
COOKIE_NAME = "shareboard_auth"
COOKIE_MAX_AGE = 30 * 24 * 60 * 60
FAIL_WINDOW = 10 * 60
FAIL_LIMIT = 3
BAN_PATH = ROOT / "banlist.txt"
F2B_PATH = ROOT / "fail2ban-banned.txt"
AUTH_LOG = ROOT / "auth.log"

MAX_TEXT = 1_000_000
MAX_FILE = 100 * 1024 * 1024
MAX_TOTAL = 2 * 1024 * 1024 * 1024
MAX_FILES = 500
MAX_UPLOAD = MAX_FILE + 1024 * 1024
MAX_BOARDS = 100
MAX_BOARD_NAME = 40
MAX_HISTORY = 200
RANDOM_KEY_BYTES = 18
RANDOM_KEY_ATTEMPTS = 8
RANDOM_KEY_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

ID_RE = re.compile(r"[0-9a-f]{32}")
BOARD_ID_RE = re.compile(r"[0-9a-f]{16}")
LOCK = threading.Lock()
AUTH_LOCK = threading.Lock()
STATE = None
AUTH_SECRET = b""
AUTH_TOKENS = []
ACCESS_KEYS = []
ACCOUNTS = []
SESSIONS = {}
FAILS = {}
BANNED = set()
F2B = set()
F2B_MTIME = None

PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>共享板</title>
<style>
:root {
  color-scheme: light dark;
  --bg: #f3f4f6;
  --card: #ffffff;
  --text: #1f2933;
  --muted: #62707c;
  --line: #d8dee6;
  --accent: #0f6b4c;
  --accent-text: #ffffff;
  --danger: #9b2c2c;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #121417;
    --card: #1c2026;
    --text: #e7ecf1;
    --muted: #a7b1bb;
    --line: #313842;
    --accent: #3dbe8b;
    --accent-text: #06281c;
    --danger: #ffb4b4;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  background: var(--bg);
  color: var(--text);
}
main { max-width: 880px; margin: 0 auto; padding: 24px 16px 48px; }
h1 { font-size: 28px; margin: 0 0 8px; }
h2 { font-size: 18px; margin: 0; }
.lead { color: var(--muted); margin-top: 0; line-height: 1.5; }
section {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 16px;
  margin-top: 16px;
}
.row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 12px;
}
.actions { display: flex; gap: 8px; flex-wrap: wrap; }
button, .filebtn {
  appearance: none;
  border: 1px solid var(--line);
  background: transparent;
  color: var(--text);
  border-radius: 8px;
  padding: 8px 12px;
  font: inherit;
  cursor: pointer;
}
button.primary, .filebtn {
  background: var(--accent);
  border-color: transparent;
  color: var(--accent-text);
}
button.danger { color: var(--danger); }
textarea {
  width: 100%;
  min-height: 240px;
  resize: vertical;
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 12px;
  font: 16px/1.5 ui-monospace, "Cascadia Mono", Consolas, monospace;
  background: transparent;
  color: inherit;
}
#status, #updated, .hint, .meta { color: var(--muted); font-size: 14px; }
#updated { margin: 8px 0 0; }
#drop {
  border: 1.5px dashed var(--line);
  border-radius: 12px;
  padding: 20px;
  text-align: center;
}
#drop.over { border-color: var(--accent); }
#files { list-style: none; padding: 0; margin: 12px 0 0; }
#files li {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 0;
  border-top: 1px solid var(--line);
}
#files a { flex: 1; color: inherit; font-weight: 600; overflow-wrap: anywhere; }
#files .empty, #history .empty { border-top: 0; color: var(--muted); }
#history { list-style: none; padding: 0; margin: 8px 0 0; }
#history li, #key-list li { padding: 6px 0; border-top: 1px solid var(--line); }
#key-list { list-style: none; padding: 0; margin: 8px 0 0; }
#new-key, #random-key {
  flex: 1;
  min-width: 8rem;
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 8px 12px;
  font: inherit;
  background: transparent;
  color: inherit;
}
.boards { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
.boards button.active { background: var(--accent); color: var(--accent-text); border-color: transparent; }
#board-name {
  flex: 1;
  min-width: 8rem;
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 8px 12px;
  font: inherit;
  background: transparent;
  color: inherit;
}
</style>
</head>
<body>
<main>
  <div class="row">
    <h1>共享板</h1>
    <button id="logout" type="button">退出</button>
  </div>
  <p class="lead">有密钥的人看到的是同一块板，可以增加、命名、删除多个文字版面，也能修改文字和附件。</p>
  <section>
    <div class="row">
      <h2>文字版面</h2>
      <div class="actions">
        <button id="add-board" type="button">新增版面</button>
      </div>
    </div>
    <div id="boards" class="boards"></div>
    <p id="empty-board" hidden>还没有文字版面。</p>
    <div id="editor">
      <div class="row">
        <input id="board-name" type="text" maxlength="40" placeholder="版面名称" autocomplete="off">
        <div class="actions">
          <button id="copy" type="button">复制</button>
          <button id="clear" type="button">清空</button>
          <button id="delete-board" class="danger" type="button">删除版面</button>
          <button id="reload-remote" type="button" hidden>载入别人的版本</button>
        </div>
      </div>
      <textarea id="text" placeholder="在这里粘贴或输入文字。停手后会自动保存，所有人都能看到。"></textarea>
      <p id="updated">还没有修改</p>
      <p id="status">正在加载…</p>
      <h3>修改历史</h3>
      <ul id="history"></ul>
    </div>
  </section>
  <section>
    <div class="row">
      <h2>附件</h2>
    </div>
    <div id="drop">
      <p>把文件拖到这里，或</p>
      <label class="filebtn">选择文件<input id="pick" type="file" multiple hidden></label>
      <p class="hint">单个文件不超过 100 MB，附件合计不超过 2 GB。</p>
    </div>
    <p id="upload-status" class="hint"></p>
    <ul id="files"></ul>
  </section>
  <section id="admin" hidden>
    <div class="row">
      <h2>密钥</h2>
    </div>
    <div class="row">
      <input id="new-key" type="password" maxlength="200" placeholder="新密钥" autocomplete="off">
      <div class="actions">
        <button id="add-key" type="button">增加密钥</button>
        <button id="add-random-key" type="button">新增随机密钥</button>
      </div>
    </div>
    <div id="random-key-box" class="row" hidden>
      <input id="random-key" type="text" readonly autocomplete="off" spellcheck="false">
      <button id="copy-random-key" type="button">复制</button>
    </div>
    <p id="key-status" class="hint"></p>
    <ul id="key-list"></ul>
  </section>
</main>
<script>
const textEl = document.getElementById("text");
const statusEl = document.getElementById("status");
const updatedEl = document.getElementById("updated");
const uploadStatusEl = document.getElementById("upload-status");
const reloadBtn = document.getElementById("reload-remote");
const dropEl = document.getElementById("drop");
let rev = -1;
let boards = [];
let activeId = "";
let baseText = "";
let dirty = false;
let saving = false;
let conflict = false;
let incoming = "";
let saveTimer = 0;
const nameEl = document.getElementById("board-name");
const editorEl = document.getElementById("editor");
const emptyBoardEl = document.getElementById("empty-board");
const adminEl = document.getElementById("admin");
const keyStatusEl = document.getElementById("key-status");

function setStatus(msg) { statusEl.textContent = msg; }
function setUploadStatus(msg) { uploadStatusEl.textContent = msg; }

function fmtTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

function fmtBeijing(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const t = new Date(d.getTime() + 8 * 60 * 60 * 1000);
  const p = function (n) { return String(n).padStart(2, "0"); };
  return t.getUTCFullYear() + "-" + p(t.getUTCMonth() + 1) + "-" + p(t.getUTCDate())
    + " " + p(t.getUTCHours()) + ":" + p(t.getUTCMinutes()) + ":" + p(t.getUTCSeconds());
}

function setUpdated(iso) {
  const text = fmtBeijing(iso);
  updatedEl.textContent = text ? ("上次修改：" + text) : "还没有修改";
}

function fmtSize(n) {
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
  return (n / 1073741824).toFixed(2) + " GB";
}

function renderFiles(files) {
  const ul = document.getElementById("files");
  ul.replaceChildren();
  if (!files || !files.length) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = "还没有附件";
    ul.appendChild(li);
    return;
  }
  for (const f of files) {
    const li = document.createElement("li");
    const a = document.createElement("a");
    a.href = "/files/" + encodeURIComponent(f.id);
    a.download = f.name;
    a.textContent = f.name;
    const meta = document.createElement("span");
    meta.className = "meta";
    meta.textContent = fmtSize(f.size) + " · " + fmtTime(f.uploaded_at);
    const del = document.createElement("button");
    del.type = "button";
    del.className = "danger";
    del.textContent = "删除";
    del.addEventListener("click", function () { removeFile(f.id, f.name); });
    li.append(a, meta, del);
    ul.appendChild(li);
  }
}

function currentBoard() {
  for (const board of boards) {
    if (board.id === activeId) return board;
  }
  return null;
}

function renderBoards() {
  const box = document.getElementById("boards");
  box.replaceChildren();
  for (const board of boards) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = board.name;
    if (board.id === activeId) button.className = "active";
    button.addEventListener("click", function () { selectBoard(board.id); });
    box.appendChild(button);
  }
}

function renderHistory(board) {
  const ul = document.getElementById("history");
  ul.replaceChildren();
  const items = board && board.history ? board.history.slice().reverse() : [];
  if (!items.length) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = "还没有修改记录";
    ul.appendChild(li);
    return;
  }
  for (const item of items) {
    const li = document.createElement("li");
    li.textContent = (item.key_mask || "未知") + " · " + (fmtBeijing(item.at) || "");
    ul.appendChild(li);
  }
}

function showEditor(board) {
  const hasBoard = !!board;
  editorEl.hidden = !hasBoard;
  emptyBoardEl.hidden = hasBoard;
  nameEl.disabled = !hasBoard;
  renderHistory(board);
  if (!hasBoard) {
    nameEl.value = "";
    textEl.value = "";
    baseText = "";
    setUpdated(null);
    return;
  }
  if (document.activeElement !== nameEl) nameEl.value = board.name;
  setUpdated(board.updated_at);
}

function apply(data, opts) {
  opts = opts || {};
  const changed = data.rev !== rev;
  boards = data.boards || [];
  if (!boards.some(function (board) { return board.id === activeId; })) {
    activeId = boards.length ? boards[0].id : "";
    dirty = false;
    conflict = false;
    reloadBtn.hidden = true;
  }
  const board = currentBoard();
  renderBoards();
  showEditor(board);
  if (board && !dirty) {
    if (textEl.value !== board.text) textEl.value = board.text;
    baseText = board.text;
    conflict = false;
    reloadBtn.hidden = true;
    if (rev === -1) setStatus("已同步");
    else if (changed && !opts.quiet) setStatus("已同步");
  } else if (board && board.text !== baseText) {
    incoming = board.text;
    if (!conflict) {
      conflict = true;
      reloadBtn.hidden = false;
      setStatus("其他人改过文字。你的内容还没保存，保存会覆盖对方。");
    }
  } else if (conflict) {
    conflict = false;
    reloadBtn.hidden = true;
  }
  rev = data.rev;
  renderFiles(data.files);
  const isAdmin = !!(data.me && data.me.admin);
  adminEl.hidden = !isAdmin;
  if (isAdmin) loadKeys();
}

function renderKeys(items) {
  const ul = document.getElementById("key-list");
  ul.replaceChildren();
  for (const item of items) {
    const li = document.createElement("li");
    const label = document.createElement("span");
    const role = item.admin ? "管理员" : "普通";
    const state = item.enabled ? "有效" : "已失效";
    label.textContent = item.key_mask + " · " + role + " · " + state;
    li.appendChild(label);
    if (item.enabled && !item.last_admin) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "danger";
      button.textContent = "设为失效";
      button.addEventListener("click", function () { disableKey(item.id, item.key_mask); });
      li.appendChild(button);
    }
    ul.appendChild(li);
  }
}

async function loadKeys() {
  try {
    const res = await fetch("/api/keys", {cache: "no-store"});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "加载失败");
    renderKeys(data.keys || []);
  } catch (err) {
    keyStatusEl.textContent = "密钥列表加载失败：" + err.message;
  }
}

async function disableKey(id, mask) {
  if (!window.confirm("把密钥「" + mask + "」设为失效？失效后不能再进入。")) return;
  keyStatusEl.textContent = "正在设置…";
  try {
    const res = await fetch("/api/keys/" + encodeURIComponent(id) + "/disable", {method: "POST"});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "设置失败");
    renderKeys(data.keys || []);
    keyStatusEl.textContent = "已设为失效";
  } catch (err) {
    keyStatusEl.textContent = err.message;
  }
}

async function pull() {
  const res = await fetch("/api/state", {cache: "no-store"});
  if (!res.ok) throw new Error("加载失败");
  apply(await res.json());
}

function scheduleSave() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(save, 700);
}

async function save() {
  if (!dirty || saving || !activeId) return;
  const text = textEl.value;
  const boardId = activeId;
  saving = true;
  setStatus("正在保存…");
  try {
    const res = await fetch("/api/text", {
      method: "PUT",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({board_id: boardId, text: text})
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "保存失败");
    boards = data.boards || [];
    rev = data.rev;
    renderBoards();
    renderFiles(data.files);
    const board = currentBoard();
    baseText = board ? board.text : text;
    if (board) setUpdated(board.updated_at);
    if (textEl.value === text && activeId === boardId) {
      dirty = false;
      conflict = false;
      reloadBtn.hidden = true;
      setStatus("已保存");
    } else if (activeId === boardId) {
      dirty = true;
      scheduleSave();
    }
  } catch (err) {
    setStatus("保存失败：" + err.message);
    if (dirty) scheduleSave();
  } finally {
    saving = false;
  }
}

async function selectBoard(id) {
  if (id === activeId) return;
  if (dirty) await save();
  activeId = id;
  dirty = false;
  conflict = false;
  reloadBtn.hidden = true;
  const board = currentBoard();
  if (board) {
    textEl.value = board.text;
    baseText = board.text;
    nameEl.value = board.name;
    setUpdated(board.updated_at);
  }
  renderBoards();
  setStatus("已同步");
}

reloadBtn.addEventListener("click", function () {
  textEl.value = incoming;
  baseText = incoming;
  dirty = false;
  conflict = false;
  reloadBtn.hidden = true;
  setStatus("已载入服务器上的文字");
});

document.getElementById("clear").addEventListener("click", function () {
  if (!activeId || textEl.value === "") return;
  textEl.value = "";
  textEl.dispatchEvent(new Event("input"));
});

document.getElementById("logout").addEventListener("click", async function () {
  if (dirty) await save();
  await fetch("/api/logout", {method: "POST"});
  location.replace("/");
});

document.getElementById("add-board").addEventListener("click", async function () {
  if (dirty) await save();
  setStatus("正在新增…");
  try {
    const res = await fetch("/api/boards", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({name: ""})
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "新增失败");
    const created = (data.boards || [])[data.boards.length - 1];
    activeId = created ? created.id : "";
    dirty = false;
    apply(data, {quiet: true});
    nameEl.focus();
    nameEl.select();
    setStatus("已新增");
  } catch (err) {
    setStatus("新增失败：" + err.message);
  }
});

document.getElementById("add-key").addEventListener("click", async function () {
  const input = document.getElementById("new-key");
  const value = input.value.trim();
  if (!value) {
    keyStatusEl.textContent = "请输入新密钥";
    return;
  }
  keyStatusEl.textContent = "正在增加…";
  try {
    const res = await fetch("/api/keys", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({key: value})
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "增加失败");
    input.value = "";
    renderKeys(data.keys || []);
    keyStatusEl.textContent = "已增加";
  } catch (err) {
    keyStatusEl.textContent = err.message;
  }
});

document.getElementById("add-random-key").addEventListener("click", async function () {
  const field = document.getElementById("random-key");
  if (field.value && !window.confirm("再生成一个？当前显示的明文会从页面上清掉，已经保存的密钥仍然有效。")) return;
  keyStatusEl.textContent = "正在生成…";
  try {
    const res = await fetch("/api/keys/random", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: "{}"
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "生成失败");
    if (typeof data.key !== "string" || !data.key) throw new Error("没有返回密钥");
    field.value = data.key;
    document.getElementById("random-key-box").hidden = false;
    field.focus();
    field.select();
    renderKeys(data.keys || []);
    keyStatusEl.textContent = "已生成。这个明文只显示这一次，请马上复制。";
  } catch (err) {
    keyStatusEl.textContent = err.message;
  }
});

document.getElementById("copy-random-key").addEventListener("click", async function () {
  const value = document.getElementById("random-key").value;
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    keyStatusEl.textContent = "已复制。刷新后只看得到打码。";
  } catch (err) {
    document.getElementById("random-key").focus();
    document.getElementById("random-key").select();
    keyStatusEl.textContent = "复制失败，请手动选择上面的密钥";
  }
});

document.getElementById("delete-board").addEventListener("click", async function () {
  const board = currentBoard();
  if (!board) return;
  if (!window.confirm("删除版面「" + board.name + "」？里面的文字会一起删掉。")) return;
  dirty = false;
  clearTimeout(saveTimer);
  setStatus("正在删除…");
  try {
    const res = await fetch("/api/boards/" + encodeURIComponent(board.id), {method: "DELETE"});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "删除失败");
    activeId = "";
    apply(data, {quiet: true});
    setStatus("已删除");
  } catch (err) {
    setStatus("删除失败：" + err.message);
  }
});

nameEl.addEventListener("change", async function () {
  const board = currentBoard();
  if (!board) return;
  const name = nameEl.value.trim();
  if (!name || name === board.name) {
    nameEl.value = board.name;
    return;
  }
  try {
    const res = await fetch("/api/boards/" + encodeURIComponent(board.id), {
      method: "PUT",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({name: name})
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "改名失败");
    apply(data, {quiet: true});
    setStatus("已改名");
  } catch (err) {
    nameEl.value = board.name;
    setStatus("改名失败：" + err.message);
  }
});

document.getElementById("copy").addEventListener("click", async function () {
  const value = textEl.value;
  try {
    await navigator.clipboard.writeText(value);
    setStatus("已复制");
  } catch (err) {
    textEl.focus();
    textEl.select();
    setStatus("浏览器没有授权自动复制，文字已选中，请按 Ctrl+C");
  }
});

textEl.addEventListener("input", function () {
  dirty = textEl.value !== baseText;
  if (!dirty) {
    conflict = false;
    reloadBtn.hidden = true;
    setStatus("已同步");
    clearTimeout(saveTimer);
    return;
  }
  setStatus("正在输入…");
  scheduleSave();
});

async function removeFile(id, name) {
  if (!window.confirm("删除附件「" + name + "」？删掉后所有人都看不到它。")) return;
  setUploadStatus("正在删除…");
  try {
    const res = await fetch("/api/files/" + encodeURIComponent(id), {method: "DELETE"});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "删除失败");
    apply(data, {quiet: true});
    setUploadStatus("已删除");
  } catch (err) {
    setUploadStatus("删除失败：" + err.message);
  }
}

function uploadOne(file) {
  return new Promise(function (resolve) {
    const body = new FormData();
    body.append("file", file);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/files");
    xhr.upload.addEventListener("progress", function (ev) {
      if (!ev.lengthComputable) return;
      const pct = Math.round(ev.loaded * 100 / ev.total);
      setUploadStatus("正在上传「" + file.name + "」" + pct + "%");
    });
    xhr.addEventListener("load", function () {
      let data = {};
      try { data = JSON.parse(xhr.responseText || "{}"); } catch (err) { data = {}; }
      if (xhr.status < 200 || xhr.status >= 300) {
        setUploadStatus(data.error || "上传失败");
        resolve(false);
        return;
      }
      apply(data, {quiet: true});
      resolve(true);
    });
    xhr.addEventListener("error", function () {
      setUploadStatus("上传失败");
      resolve(false);
    });
    xhr.send(body);
  });
}

async function uploadFiles(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  for (const file of files) {
    if (file.size > 100 * 1024 * 1024) {
      setUploadStatus("「" + file.name + "」超过 100 MB");
      return;
    }
  }
  for (const file of files) {
    const ok = await uploadOne(file);
    if (!ok) return;
  }
  setUploadStatus("已上传");
}

document.getElementById("pick").addEventListener("change", function (ev) {
  uploadFiles(ev.target.files);
  ev.target.value = "";
});

dropEl.addEventListener("dragover", function (ev) {
  ev.preventDefault();
  dropEl.classList.add("over");
});
dropEl.addEventListener("dragleave", function () { dropEl.classList.remove("over"); });
dropEl.addEventListener("drop", function (ev) {
  ev.preventDefault();
  dropEl.classList.remove("over");
  uploadFiles(ev.dataTransfer.files);
});

pull().catch(function (err) { setStatus(err.message); });
setInterval(function () {
  if (saving) return;
  pull().catch(function (err) { setStatus("刷新失败：" + err.message); });
}, 3000);
</script>
</body>
</html>
"""


GATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>共享板</title>
<style>
:root {
  color-scheme: light dark;
  --bg: #f3f4f6;
  --card: #ffffff;
  --text: #1f2933;
  --muted: #62707c;
  --line: #d8dee6;
  --accent: #0f6b4c;
  --accent-text: #ffffff;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #121417;
    --card: #1c2026;
    --text: #e7ecf1;
    --muted: #a7b1bb;
    --line: #313842;
    --accent: #3dbe8b;
    --accent-text: #06281c;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  background: var(--bg);
  color: var(--text);
}
main { max-width: 420px; margin: 12vh auto 0; padding: 24px 16px; }
h1 { font-size: 28px; margin: 0 0 8px; }
.lead { color: var(--muted); margin-top: 0; line-height: 1.5; }
form {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 16px;
}
label { display: block; margin-bottom: 8px; }
input {
  width: 100%;
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 10px 12px;
  font: 16px/1.4 inherit;
  background: transparent;
  color: inherit;
}
button {
  margin-top: 12px;
  appearance: none;
  border: 0;
  border-radius: 8px;
  padding: 8px 14px;
  font: inherit;
  cursor: pointer;
  background: var(--accent);
  color: var(--accent-text);
}
#gate-status { color: var(--muted); min-height: 1.4em; }
</style>
</head>
<body>
<main>
  <h1>共享板</h1>
  <p class="lead">输入密钥后进入。</p>
  <form id="gate">
    <label for="key">密钥</label>
    <input id="key" type="password" autocomplete="current-password" autofocus>
    <button type="submit">进入</button>
    <p id="gate-status"></p>
  </form>
</main>
<script>
document.getElementById("gate").addEventListener("submit", async function (ev) {
  ev.preventDefault();
  const status = document.getElementById("gate-status");
  status.textContent = "正在验证…";
  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({key: document.getElementById("key").value})
    });
    const data = await res.json().catch(function () { return {}; });
    if (!res.ok) {
      status.textContent = data.error || "密钥不正确";
      return;
    }
    location.reload();
  } catch (err) {
    status.textContent = "验证失败";
  }
});
</script>
</body>
</html>
"""


class QuotaError(Exception):
    pass


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fresh_state():
    return {"rev": 0, "boards": [], "files": []}


def clean_board_name(raw):
    return re.sub(r"[\x00-\x1f]", " ", str(raw or "")).strip()[:MAX_BOARD_NAME]


def make_board(name, text="", updated_at=None):
    body = text if isinstance(text, str) else ""
    return {
        "id": secrets.token_hex(8),
        "name": name,
        "text": body[:MAX_TEXT],
        "updated_at": updated_at,
        "history": [],
    }


def mask_key(key):
    if len(key) <= 2:
        return "***"
    if len(key) <= 6:
        return key[0] + "***" + key[-1]
    return key[:3] + "***" + key[-3:]


def clean_history(raw):
    history = []
    if not isinstance(raw, list):
        return history
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        shown = entry.get("key_mask")
        if not isinstance(shown, str):
            continue
        shown = shown.strip()
        if not shown or len(shown) > 16 or "***" not in shown:
            continue
        history.append({"key_mask": shown, "at": entry.get("at")})
    return history[-MAX_HISTORY:]


def load_state():
    if not STATE_PATH.exists():
        return fresh_state()
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return fresh_state()
    if not isinstance(data, dict):
        return fresh_state()
    files = []
    for item in data.get("files") or []:
        if not isinstance(item, dict):
            continue
        fid = item.get("id")
        if not isinstance(fid, str) or not ID_RE.fullmatch(fid):
            continue
        if not (FILES / fid).is_file():
            continue
        files.append({
            "id": fid,
            "name": clean_name(str(item.get("name") or "file")),
            "size": int(item.get("size") or 0),
            "uploaded_at": item.get("uploaded_at"),
        })
    boards = []
    raw_boards = data.get("boards")
    if isinstance(raw_boards, list):
        for item in raw_boards:
            if not isinstance(item, dict):
                continue
            bid = item.get("id")
            if not isinstance(bid, str) or not BOARD_ID_RE.fullmatch(bid):
                continue
            text = item.get("text") if isinstance(item.get("text"), str) else ""
            boards.append({
                "id": bid,
                "name": clean_board_name(item.get("name")) or "未命名",
                "text": text[:MAX_TEXT],
                "updated_at": item.get("updated_at"),
                "history": clean_history(item.get("history")),
            })
            if len(boards) >= MAX_BOARDS:
                break
    elif "text" in data or data.get("updated_at"):
        legacy = data.get("text") if isinstance(data.get("text"), str) else ""
        boards.append(make_board("版面 1", legacy, data.get("updated_at")))
    return {
        "rev": int(data.get("rev") or 0),
        "boards": boards,
        "files": files,
    }


def save_state():
    tmp = STATE_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(STATE, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, STATE_PATH)


def view_unlocked():
    return {
        "rev": STATE["rev"],
        "boards": [dict(board) for board in STATE["boards"]],
        "files": [dict(item) for item in reversed(STATE["files"])],
    }


def find_board(board_id):
    for board in STATE["boards"]:
        if board["id"] == board_id:
            return board
    return None


def clean_name(name):
    name = name.replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f]", " ", name).strip().strip(".")
    if name in {"", ".", ".."}:
        return "file"
    return name[:180]


def content_disposition(name):
    ascii_name = []
    for ch in name:
        if 32 <= ord(ch) < 127 and ch not in {'"', "\\"}:
            ascii_name.append(ch)
        else:
            ascii_name.append("_")
    fallback = "".join(ascii_name).strip()
    if not any(ch.isalnum() for ch in fallback):
        fallback = "file"
    return "attachment; filename=\"%s\"; filename*=UTF-8''%s" % (fallback, quote(name, safe=""))


def parse_uploads(content_type, body):
    match = re.search(r'boundary="?([^";]+)"?', content_type or "")
    if not match:
        raise ValueError("没有找到上传数据")
    boundary = match.group(1).encode("utf-8", "replace")
    found = []
    for part in body.split(b"--" + boundary):
        if part.startswith(b"--"):
            continue
        if part.startswith(b"\r\n"):
            part = part[2:]
        elif part.startswith(b"\n"):
            part = part[1:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        elif part.endswith(b"\n"):
            part = part[:-1]
        header_blob, sep, data = part.partition(b"\r\n\r\n")
        if not sep:
            header_blob, sep, data = part.partition(b"\n\n")
        if not sep:
            continue
        header_text = header_blob.decode("utf-8", "replace")
        disposition = ""
        for line in header_text.splitlines():
            if line.lower().startswith("content-disposition:"):
                disposition = line.split(":", 1)[1]
                break
        if "filename" not in disposition.lower():
            continue
        star = re.search(r"filename\*\s*=\s*(?:UTF-8|utf-8)''([^;\r\n]+)", disposition)
        quoted = re.search(r'filename\s*=\s*"([^"]*)"', disposition)
        plain = re.search(r"filename\s*=\s*([^;]+)", disposition)
        if star:
            fname = unquote(star.group(1).strip())
        elif quoted:
            fname = quoted.group(1)
        elif plain:
            fname = plain.group(1).strip().strip('"')
        else:
            fname = "file"
        found.append((clean_name(fname), data))
    return found


def set_text(board_id, text, key_mask):
    with LOCK:
        board = find_board(board_id)
        if board is None:
            return None
        if board["text"] == text:
            return view_unlocked()
        when = now_iso()
        board["text"] = text
        board["updated_at"] = when
        history = list(board.get("history") or [])
        history.append({"key_mask": key_mask, "at": when})
        board["history"] = history[-MAX_HISTORY:]
        STATE["rev"] += 1
        save_state()
        return view_unlocked()


def create_board(name):
    with LOCK:
        if len(STATE["boards"]) >= MAX_BOARDS:
            raise QuotaError("文字版面不能超过 100 个")
        label = clean_board_name(name) or ("版面 %d" % (len(STATE["boards"]) + 1))
        STATE["boards"].append(make_board(label))
        STATE["rev"] += 1
        save_state()
        return view_unlocked()


def rename_board(board_id, name):
    label = clean_board_name(name)
    if not label:
        raise ValueError("名称不能为空")
    with LOCK:
        board = find_board(board_id)
        if board is None:
            return None
        if board["name"] == label:
            return view_unlocked()
        board["name"] = label
        STATE["rev"] += 1
        save_state()
        return view_unlocked()


def delete_board(board_id):
    with LOCK:
        kept = [board for board in STATE["boards"] if board["id"] != board_id]
        if len(kept) == len(STATE["boards"]):
            return None
        STATE["boards"] = kept
        STATE["rev"] += 1
        save_state()
        return view_unlocked()


def add_files(items):
    with LOCK:
        old_files = list(STATE["files"])
        written = []
        total = sum(item["size"] for item in STATE["files"])
        try:
            if not items:
                raise ValueError("没有文件")
            for name, data in items:
                if len(data) > MAX_FILE:
                    raise QuotaError("单个文件不能超过 100 MB")
                if len(STATE["files"]) >= MAX_FILES:
                    raise QuotaError("附件数量不能超过 500 个")
                if total + len(data) > MAX_TOTAL:
                    raise QuotaError("附件总量不能超过 2 GB")
                fid = secrets.token_hex(16)
                tmp = FILES / (fid + ".tmp")
                tmp.write_bytes(data)
                os.replace(tmp, FILES / fid)
                written.append(fid)
                STATE["files"].append({
                    "id": fid,
                    "name": name,
                    "size": len(data),
                    "uploaded_at": now_iso(),
                })
                total += len(data)
            STATE["rev"] += 1
            save_state()
            return view_unlocked()
        except Exception:
            STATE["files"] = old_files
            for fid in written:
                path = FILES / fid
                if path.exists():
                    path.unlink()
                tmp = FILES / (fid + ".tmp")
                if tmp.exists():
                    tmp.unlink()
            raise


def delete_file(fid):
    with LOCK:
        keep = [item for item in STATE["files"] if item["id"] != fid]
        if len(keep) == len(STATE["files"]):
            return None
        path = FILES / fid
        if path.exists():
            path.unlink()
        STATE["files"] = keep
        STATE["rev"] += 1
        save_state()
        return view_unlocked()


def token_for(key):
    digest = hmac.new(AUTH_SECRET, key.encode("utf-8"), hashlib.sha256).hexdigest()
    for token in AUTH_TOKENS:
        if hmac.compare_digest(digest, token):
            return token
    return None


def rebuild_tokens():
    global ACCESS_KEYS, AUTH_TOKENS
    enabled = [account for account in ACCOUNTS if account["enabled"]]
    ACCESS_KEYS = [account["key"] for account in enabled]
    AUTH_TOKENS = [
        hmac.new(AUTH_SECRET, key.encode("utf-8"), hashlib.sha256).hexdigest()
        for key in ACCESS_KEYS
    ]


def save_accounts():
    payload = [
        {
            "id": account["id"],
            "key": account["key"],
            "admin": account["admin"],
            "enabled": account["enabled"],
            "created_at": account["created_at"],
        }
        for account in ACCOUNTS
    ]
    tmp = ACCOUNTS_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, ACCOUNTS_PATH)


def accounts_public():
    enabled_admins = sum(1 for account in ACCOUNTS if account["admin"] and account["enabled"])
    return [
        {
            "id": account["id"],
            "key_mask": mask_key(account["key"]),
            "admin": account["admin"],
            "enabled": account["enabled"],
            "created_at": account["created_at"],
            "last_admin": account["admin"] and account["enabled"] and enabled_admins == 1,
        }
        for account in ACCOUNTS
    ]


def read_accounts():
    if ACCOUNTS_PATH.is_file():
        data = json.loads(ACCOUNTS_PATH.read_text(encoding="utf-8"))
        accounts = []
        if not isinstance(data, list):
            raise SystemExit("bad access.json")
        for item in data:
            if not isinstance(item, dict):
                continue
            key = item.get("key")
            account_id = item.get("id")
            if not isinstance(key, str) or not key.strip():
                continue
            if not isinstance(account_id, str) or not BOARD_ID_RE.fullmatch(account_id):
                continue
            accounts.append({
                "id": account_id,
                "key": key,
                "admin": bool(item.get("admin")),
                "enabled": bool(item.get("enabled")),
                "created_at": item.get("created_at"),
            })
        if not accounts:
            raise SystemExit("empty access.json")
        return accounts
    if not ACCESS_PATH.is_file():
        raise SystemExit("missing %s" % ACCESS_PATH)
    accounts = []
    for line in ACCESS_PATH.read_text(encoding="utf-8").splitlines():
        item = line.strip()
        if not item or item.startswith("#"):
            continue
        accounts.append({
            "id": secrets.token_hex(8),
            "key": item,
            "admin": False,
            "enabled": True,
            "created_at": None,
        })
    if not accounts:
        raise SystemExit("empty %s" % ACCESS_PATH)
    return accounts


def load_access():
    global AUTH_SECRET, ACCOUNTS
    if SECRET_PATH.is_file():
        AUTH_SECRET = SECRET_PATH.read_bytes()
    else:
        AUTH_SECRET = secrets.token_bytes(32)
        SECRET_PATH.write_bytes(AUTH_SECRET)
        os.chmod(SECRET_PATH, 0o600)
    if len(AUTH_SECRET) < 16:
        raise SystemExit("auth secret is too short")
    ACCOUNTS = read_accounts()
    if not ACCOUNTS_PATH.is_file():
        save_accounts()
    rebuild_tokens()
    load_sessions()
    if not AUTH_TOKENS:
        raise SystemExit("no enabled keys")


def same_secret(left, right):
    if len(left) != len(right):
        return False
    return hmac.compare_digest(left, right)


def find_account_by_key(raw):
    for account in ACCOUNTS:
        if same_secret(account["key"], raw):
            return account
    return None


def load_sessions():
    global SESSIONS
    SESSIONS = {}
    if not SESSIONS_PATH.is_file():
        return
    try:
        data = json.loads(SESSIONS_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    now = time.time()
    if not isinstance(data, dict):
        return
    for token, item in data.items():
        if not isinstance(token, str) or not isinstance(item, dict):
            continue
        expires = item.get("expires")
        account_id = item.get("account_id")
        if not isinstance(expires, (int, float)) or expires <= now:
            continue
        if not isinstance(account_id, str):
            continue
        SESSIONS[token] = {"account_id": account_id, "expires": expires}


def save_sessions():
    tmp = SESSIONS_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(SESSIONS), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, SESSIONS_PATH)


def create_session(account):
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = {"account_id": account["id"], "expires": time.time() + COOKIE_MAX_AGE}
    save_sessions()
    return token


def drop_session(token):
    if token in SESSIONS:
        del SESSIONS[token]
        save_sessions()


def account_for_cookie(cookie_value):
    record = SESSIONS.get(cookie_value or "")
    if not record or record["expires"] <= time.time():
        return None
    for account in ACCOUNTS:
        if account["id"] == record["account_id"] and account["enabled"]:
            return account
    return None


def actor_mask(cookie_value):
    account = account_for_cookie(cookie_value)
    if account is None:
        return "未知"
    return mask_key(account["key"])


def add_account(raw):
    if not isinstance(raw, str):
        raise ValueError("密钥无效")
    raw = raw.strip()
    if not raw or len(raw) > 200 or any(ch in raw for ch in "\r\n\x00"):
        raise ValueError("密钥无效")
    with AUTH_LOCK:
        if find_account_by_key(raw) is not None:
            raise ValueError("这个密钥已经存在")
        ACCOUNTS.append({
            "id": secrets.token_hex(8),
            "key": raw,
            "admin": False,
            "enabled": True,
            "created_at": now_iso(),
        })
        save_accounts()
        rebuild_tokens()
        return accounts_public()


def add_random_account():
    with AUTH_LOCK:
        for _ in range(RANDOM_KEY_ATTEMPTS):
            raw = secrets.token_urlsafe(RANDOM_KEY_BYTES)
            if len(raw) != 24 or any(ch not in RANDOM_KEY_CHARS for ch in raw):
                continue
            if find_account_by_key(raw) is not None:
                continue
            ACCOUNTS.append({
                "id": secrets.token_hex(8),
                "key": raw,
                "admin": False,
                "enabled": True,
                "created_at": now_iso(),
            })
            save_accounts()
            rebuild_tokens()
            return raw, accounts_public()
        raise ValueError("暂时无法生成不重复的密钥")


def disable_account(account_id):
    with AUTH_LOCK:
        target = None
        enabled_admins = 0
        for account in ACCOUNTS:
            if account["admin"] and account["enabled"]:
                enabled_admins += 1
            if account["id"] == account_id:
                target = account
        if target is None:
            return None
        if target["admin"] and target["enabled"] and enabled_admins <= 1:
            raise ValueError("不能让最后一位管理员失效")
        if target["enabled"]:
            target["enabled"] = False
            save_accounts()
            rebuild_tokens()
            expired = [token for token, item in SESSIONS.items() if item["account_id"] == target["id"]]
            for token in expired:
                del SESSIONS[token]
            if expired:
                save_sessions()
        return accounts_public()


def normalize_ip(raw):
    try:
        ip = ipaddress.ip_address((raw or "").strip())
    except ValueError:
        return ""
    if ip.is_loopback or ip.is_unspecified:
        return ""
    return str(ip)


def read_ip_file(path):
    found = set()
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return found
    for line in text.splitlines():
        ip = normalize_ip(line)
        if ip:
            found.add(ip)
    return found


def load_bans():
    global BANNED
    BANNED = read_ip_file(BAN_PATH)


def refresh_f2b():
    global F2B, F2B_MTIME
    try:
        mtime = F2B_PATH.stat().st_mtime_ns
    except OSError:
        return
    if mtime == F2B_MTIME:
        return
    F2B = read_ip_file(F2B_PATH)
    F2B_MTIME = mtime


def is_banned(ip):
    with AUTH_LOCK:
        refresh_f2b()
        return ip in BANNED or ip in F2B


def register_failure(ip):
    now = time.monotonic()
    with AUTH_LOCK:
        refresh_f2b()
        if ip in BANNED or ip in F2B:
            return "ban"
        stamps = [stamp for stamp in FAILS.get(ip, []) if now - stamp <= FAIL_WINDOW]
        stamps.append(now)
        if len(stamps) >= FAIL_LIMIT:
            FAILS.pop(ip, None)
            BANNED.add(ip)
            tmp = BAN_PATH.with_suffix(".txt.tmp")
            tmp.write_text("".join(item + "\n" for item in sorted(BANNED)), encoding="utf-8")
            os.replace(tmp, BAN_PATH)
            banned_now = True
        else:
            FAILS[ip] = stamps
            banned_now = False
    if banned_now:
        stamp = datetime.now().strftime("%b %d %H:%M:%S")
        line = "%s shareboard-ban %s\n" % (stamp, ip)
        sys.stderr.write(line)
        sys.stderr.flush()
        with AUTH_LOG.open("a", encoding="utf-8") as handle:
            handle.write(line)
        return "ban"
    return "fail"


def register_success(ip):
    with AUTH_LOCK:
        if ip not in BANNED and ip not in F2B:
            FAILS.pop(ip, None)


def init_storage():
    global STATE
    ROOT.mkdir(parents=True, exist_ok=True)
    FILES.mkdir(parents=True, exist_ok=True)
    load_access()
    load_bans()
    STATE = load_state()
    known = {item["id"] for item in STATE["files"]}
    for path in FILES.iterdir():
        if path.is_file() and path.name not in known and not path.name.endswith(".tmp"):
            path.unlink()
    save_state()


class Handler(BaseHTTPRequestHandler):
    server_version = "shareboard"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.client_ip(), fmt % args))

    def client_ip(self):
        peer = self.client_address[0]
        if peer.startswith("::ffff:"):
            peer = peer[7:]
        raw = peer
        if peer in ("127.0.0.1", "::1"):
            raw = (self.headers.get("X-Real-IP") or "").strip()
        return normalize_ip(raw)

    def _guard(self):
        ip = self.client_ip()
        if not ip:
            self._json(400, {"error": "无法识别地址"})
            return None
        if is_banned(ip):
            self._json(403, {"error": "禁止访问"})
            return None
        return ip

    def _common(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send(self, code, body, content_type):
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self._common()
        self.end_headers()
        self.wfile.write(raw)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def _read_body(self, limit):
        if self.headers.get("Content-Length") is None:
            self._json(411, {"error": "缺少 Content-Length"})
            return None
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._json(400, {"error": "Content-Length 不正确"})
            return None
        if length < 0 or length > limit:
            self._json(413, {"error": "内容太大"})
            return None
        return self.rfile.read(length)

    def _path(self):
        return unquote(self.path.split("?", 1)[0])

    def _cookies(self):
        found = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" not in part:
                continue
            name, value = part.split("=", 1)
            found[name.strip()] = value.strip()
        return found

    def _authed(self):
        return self._account() is not None

    def _deny(self):
        self._json(401, {"error": "需要密钥"})

    def _account(self):
        with AUTH_LOCK:
            return account_for_cookie(self._cookies().get(COOKIE_NAME, ""))

    def _state(self):
        with LOCK:
            view = view_unlocked()
        account = self._account()
        view["me"] = {
            "admin": bool(account and account["admin"]),
            "key_mask": mask_key(account["key"]) if account else "",
        }
        return view

    def _require_admin(self):
        account = self._account()
        if account is None or not account["admin"]:
            self._json(403, {"error": "需要管理员密钥"})
            return None
        return account

    def do_GET(self):
        if self._guard() is None:
            return
        path = self._path()
        if path == "/favicon.ico":
            self.send_response(204)
            self._common()
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/api/health":
            self._json(200, {"ok": True})
            return
        if path == "/":
            self._send(200, PAGE if self._authed() else GATE, "text/html; charset=utf-8")
            return
        if not self._authed():
            self._deny()
            return
        if path == "/api/keys":
            if self._require_admin() is None:
                return
            with AUTH_LOCK:
                listed = accounts_public()
            self._json(200, {"keys": listed})
            return
        if path == "/api/state":
            self._json(200, self._state())
            return
        if path.startswith("/files/"):
            fid = path[len("/files/"):]
            if not ID_RE.fullmatch(fid):
                self._json(404, {"error": "没有这个附件"})
                return
            with LOCK:
                meta = next((item for item in STATE["files"] if item["id"] == fid), None)
                if meta is None:
                    self._json(404, {"error": "没有这个附件"})
                    return
                name = meta["name"]
            file_path = FILES / fid
            try:
                handle = file_path.open("rb")
                size = file_path.stat().st_size
            except OSError:
                self._json(404, {"error": "没有这个附件"})
                return
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header("Content-Disposition", content_disposition(name))
                self._common()
                self.end_headers()
                while True:
                    chunk = handle.read(256 * 1024)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                handle.close()
            return
        self._json(404, {"error": "没有这个页面"})

    def do_PUT(self):
        if self._guard() is None:
            return
        if not self._authed():
            self._deny()
            return
        path = self._path()
        if path == "/api/text":
            self._put_text()
            return
        prefix = "/api/boards/"
        if path.startswith(prefix):
            self._rename_board(path[len(prefix):])
            return
        self._json(404, {"error": "没有这个页面"})

    def _read_json(self, limit):
        body = self._read_body(limit)
        if body is None:
            return None
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "格式不正确"})
            return None
        if not isinstance(payload, dict):
            self._json(400, {"error": "格式不正确"})
            return None
        return payload

    def _put_text(self):
        payload = self._read_json(MAX_TEXT * 4 + 1024)
        if payload is None:
            return
        board_id = payload.get("board_id")
        text = payload.get("text")
        if not isinstance(board_id, str) or not BOARD_ID_RE.fullmatch(board_id):
            self._json(400, {"error": "缺少版面"})
            return
        if not isinstance(text, str):
            self._json(400, {"error": "缺少文字"})
            return
        if len(text) > MAX_TEXT:
            self._json(413, {"error": "文字不能超过 100 万字"})
            return
        view = set_text(board_id, text, actor_mask(self._cookies().get(COOKIE_NAME, "")))
        if view is None:
            self._json(404, {"error": "没有这个版面"})
            return
        self._json(200, self._state())

    def _rename_board(self, board_id):
        if not BOARD_ID_RE.fullmatch(board_id):
            self._json(404, {"error": "没有这个版面"})
            return
        payload = self._read_json(4096)
        if payload is None:
            return
        try:
            view = rename_board(board_id, payload.get("name"))
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        if view is None:
            self._json(404, {"error": "没有这个版面"})
            return
        self._json(200, self._state())

    def _create_board(self):
        payload = self._read_json(4096)
        if payload is None:
            return
        try:
            view = create_board(payload.get("name"))
        except QuotaError as exc:
            self._json(413, {"error": str(exc)})
            return
        self._json(200, self._state())

    def _add_key(self):
        if self._require_admin() is None:
            return
        payload = self._read_json(4096)
        if payload is None:
            return
        try:
            listed = add_account(payload.get("key"))
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, {"keys": listed})

    def _add_random_key(self):
        if self._require_admin() is None:
            return
        try:
            raw, listed = add_random_account()
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, {"key": raw, "keys": listed})

    def _disable_key(self, path):
        if self._require_admin() is None:
            return
        prefix = "/api/keys/"
        suffix = "/disable"
        if not (path.startswith(prefix) and path.endswith(suffix)):
            self._json(404, {"error": "没有这个密钥"})
            return
        account_id = path[len(prefix):-len(suffix)]
        if not BOARD_ID_RE.fullmatch(account_id):
            self._json(404, {"error": "没有这个密钥"})
            return
        try:
            listed = disable_account(account_id)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        if listed is None:
            self._json(404, {"error": "没有这个密钥"})
            return
        self._json(200, {"keys": listed})

    def _login(self, ip):
        body = self._read_body(4096)
        if body is None:
            return
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "格式不正确"})
            return
        key = payload.get("key") if isinstance(payload, dict) else None
        if not isinstance(key, str):
            if register_failure(ip) == "ban":
                self._json(403, {"error": "禁止访问"})
            else:
                self._json(401, {"error": "密钥不正确"})
            return
        with AUTH_LOCK:
            account = find_account_by_key(key)
            if account is None:
                status = "missing"
                token = None
            elif not account["enabled"]:
                status = "disabled"
                token = None
            else:
                status = "ok"
                token = create_session(account)
        if status == "disabled":
            self._json(401, {"error": "密钥已失效"})
            return
        if status != "ok":
            if register_failure(ip) == "ban":
                self._json(403, {"error": "禁止访问"})
            else:
                self._json(401, {"error": "密钥不正确"})
            return
        register_success(ip)
        raw = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header(
            "Set-Cookie",
            "%s=%s; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=%d" % (COOKIE_NAME, token, COOKIE_MAX_AGE),
        )
        self._common()
        self.end_headers()
        self.wfile.write(raw)

    def _logout(self):
        with AUTH_LOCK:
            drop_session(self._cookies().get(COOKIE_NAME, ""))
        raw = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header(
            "Set-Cookie",
            "%s=; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=0" % COOKIE_NAME,
        )
        self._common()
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        ip = self._guard()
        if ip is None:
            return
        path = self._path()
        if path == "/api/login":
            self._login(ip)
            return
        if path == "/api/logout":
            self._logout()
            return
        if not self._authed():
            self._deny()
            return
        if path == "/api/keys/random":
            self._add_random_key()
            return
        if path == "/api/keys":
            self._add_key()
            return
        if path.startswith("/api/keys/") and path.endswith("/disable"):
            self._disable_key(path)
            return
        if path == "/api/boards":
            self._create_board()
            return
        if path != "/api/files":
            self._json(404, {"error": "没有这个页面"})
            return
        body = self._read_body(MAX_UPLOAD)
        if body is None:
            return
        try:
            items = parse_uploads(self.headers.get("Content-Type"), body)
            add_files(items)
            self._json(200, self._state())
        except QuotaError as exc:
            self._json(413, {"error": str(exc)})
        except ValueError as exc:
            self._json(400, {"error": str(exc)})

    def do_DELETE(self):
        if self._guard() is None:
            return
        if not self._authed():
            self._deny()
            return
        path = self._path()
        if path == "/api/keys" or path.startswith("/api/keys/"):
            self._json(405, {"error": "不能删除密钥"})
            return
        board_prefix = "/api/boards/"
        if path.startswith(board_prefix):
            board_id = path[len(board_prefix):]
            if not BOARD_ID_RE.fullmatch(board_id):
                self._json(404, {"error": "没有这个版面"})
                return
            view = delete_board(board_id)
            if view is None:
                self._json(404, {"error": "没有这个版面"})
                return
            self._json(200, self._state())
            return
        prefix = "/api/files/"
        if not path.startswith(prefix):
            self._json(404, {"error": "没有这个页面"})
            return
        fid = path[len(prefix):]
        if not ID_RE.fullmatch(fid):
            self._json(404, {"error": "没有这个附件"})
            return
        view = delete_file(fid)
        if view is None:
            self._json(404, {"error": "没有这个附件"})
            return
        self._json(200, self._state())


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    init_storage()
    server = Server((HOST, PORT), Handler)
    print("shareboard listening on %s:%s" % (HOST, PORT), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
