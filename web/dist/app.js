// aigate admin SPA: dependency-free, served from the gateway's admin
// listener. The admin token is kept in sessionStorage and sent on every
// request as a Bearer header (no cookies, no CSRF surface).
"use strict";

const TOKEN_KEY = "aigate_admin_token";

// ---------- API client ----------

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  const token = sessionStorage.getItem(TOKEN_KEY);
  if (token) headers.Authorization = "Bearer " + token;
  const res = await fetch(path, {
    method: opts.method || "GET",
    headers,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  let data = null;
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("json")) data = await res.json();
  if (!res.ok) {
    if (res.status === 401) {
      sessionStorage.removeItem(TOKEN_KEY);
      location.hash = "#/login";
      throw new Error("会话失效，请重新登录");
    }
    if (res.status === 409) {
      const detail = (data && data.error) || "该配置已被修改";
      throw new Error("操作冲突：" + detail + "。请刷新页面后重试");
    }
    throw new Error((data && data.error) || res.statusText);
  }
  return data;
}

function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
function fmtTime(ms) {
  if (!ms) return "-";
  const d = new Date(Number(ms));
  return isNaN(d) ? String(ms) : d.toLocaleString();
}
function splitList(s) {
  if (Array.isArray(s)) return s;
  return String(s || "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
}
function num(v) {
  const n = Number(v || 0);
  return Number.isFinite(n) ? n : 0;
}
function paramHint(spec) {
  if (!spec) return "";
  if (spec.enum) return "(enum)";
  if (spec.regex) return "(regex)";
  if (spec.maxLen) return "(≤" + spec.maxLen + ")";
  return "";
}

function flash(root, msg, kind) {
  const div = document.createElement("div");
  div.className = "flash " + (kind === true ? "ok" : kind === "warn" ? "warn" : "err");
  div.textContent = msg;
  div.title = "点击关闭";
  div.onclick = () => div.remove();
  root.prepend(div);
  setTimeout(() => div.remove(), 6000);
}

async function copyText(t) {
  try {
    await navigator.clipboard.writeText(t);
    return true;
  } catch (e) {
    const ta = document.createElement("textarea");
    ta.value = t;
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  }
}

// confirmDlg replaces window.confirm: same yes/no semantics, consistent
// styling, Esc/Enter keys work. Single instance: a second call while a
// dialog is open is ignored (resolves false) so keydown handlers never
// stack up across dialogs.
let confirmState = null; // { close, resolve }
function confirmDlg(msg) {
  if (confirmState) return Promise.resolve(false);
  const ov = document.createElement("div");
  ov.className = "modal";
  ov.innerHTML = `
    <div class="modal-box">
      <p>${esc(msg)}</p>
      <div class="row">
        <button id="m-ok" class="danger">确认</button>
        <button id="m-cancel">取消</button>
      </div>
    </div>`;
  document.body.appendChild(ov);
  const st = { close: null, resolve: null };
  confirmState = st;
  const close = (v) => {
    if (confirmState !== st) return;
    confirmState = null;
    document.removeEventListener("keydown", h);
    ov.remove();
    if (st.resolve) st.resolve(v);
  };
  const h = (e) => {
    if (e.key === "Escape") close(false);
    if (e.key === "Enter") close(true);
  };
  document.addEventListener("keydown", h);
  ov.querySelector("#m-ok").onclick = () => close(true);
  ov.querySelector("#m-cancel").onclick = () => close(false);
  ov.querySelector("#m-ok").focus();
  st.close = close;
  return new Promise((res) => {
    st.resolve = res;
  });
}

// Cancel any open confirm dialog (e.g. on navigation away).
function cancelOpenConfirms() {
  if (confirmState) confirmState.close(false);
}

function fmtBytes(n) {
  n = Number(n) || 0;
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KiB";
  return (n / 1048576).toFixed(1) + " MiB";
}

// ---------- login ----------

function renderLogin(root) {
  root.innerHTML = `
    <div class="login-box">
      <h1>aigate 管理</h1>
      <label>管理员 Token</label>
      <input id="tok" type="password" autocomplete="off" placeholder="粘贴 admin token">
      <button id="go" class="primary">登录</button>
      <p id="err" class="err"></p>
      <p class="hint">token 来自 bootstrap 的 adminToken / adminTokenHash。
      仅保存在本浏览器会话（sessionStorage），关闭标签页即失效。</p>
    </div>`;
  const go = async () => {
    const tok = document.getElementById("tok").value.trim();
    if (!tok) return;
    try {
      await api("/v1/admin/ping", { headers: { Authorization: "Bearer " + tok } });
      sessionStorage.setItem(TOKEN_KEY, tok);
      location.hash = "#/hosts";
      render();
    } catch (e) {
      document.getElementById("err").textContent = "登录失败：" + e.message;
    }
  };
  document.getElementById("go").onclick = go;
  document.getElementById("tok").onkeydown = (e) => e.key === "Enter" && go();
}

// ---------- shell ----------

const PAGES = [
  ["overview", "概览"],
  ["hosts", "主机"],
  ["principals", "主体"],
  ["tokens", "令牌"],
  ["actions", "动作"],
  ["settings", "设置"],
  ["audit", "审计"],
  ["changes", "变更"],
];

function shell(root, page) {
  root.innerHTML = `
    <div class="layout">
      <aside>
        <div class="brand">aigate</div>
        ${PAGES.map(
          ([k, label]) => `<a href="#/${k}" class="${k === page ? "active" : ""}">${label}</a>`
        ).join("")}
        <div class="aside-foot">
          <a href="#" id="theme">主题</a>
          <a href="#" id="logout" class="muted">退出</a>
        </div>
      </aside>
      <main id="page" class="page"></main>
    </div>`;
  document.getElementById("logout").onclick = (e) => {
    e.preventDefault();
    sessionStorage.removeItem(TOKEN_KEY);
    location.hash = "#/login";
    render();
  };
  const theme = document.getElementById("theme");
  theme.textContent = "主题：" + (document.documentElement.dataset.theme === "light" ? "亮色" : "暗色");
  theme.onclick = (e) => {
    e.preventDefault();
    const next = document.documentElement.dataset.theme === "light" ? "" : "light";
    if (next) document.documentElement.dataset.theme = next;
    else delete document.documentElement.dataset.theme;
    localStorage.setItem("aigate_theme", next);
    theme.textContent = "主题：" + (next ? "亮色" : "暗色");
  };
  return document.getElementById("page");
}

// Restore the persisted theme before the first paint.
(function () {
  const t = localStorage.getItem("aigate_theme");
  if (t) document.documentElement.dataset.theme = t;
})();

// ---------- generic CRUD page ----------

function crudPage(p, d) {
  let rows = [];
  async function list() {
    const data = await api("/v1/admin/" + d.key);
    rows = data[d.key] || [];
    if (d.map) rows = rows.map(d.map);
    draw();
  }
  function draw() {
    p.innerHTML = `
      <div class="hd"><h2>${d.title}</h2>
        <input id="flt" class="flt" placeholder="搜索…">
        <button id="new" class="primary">新建</button></div>
      <div class="table-wrap"><table><thead><tr>
        ${d.columns.map((c) => `<th>${c.label}</th>`).join("")}
        <th>操作</th></tr></thead>
      <tbody id="rows"></tbody></table></div>
      <div id="form" class="form hidden"></div>`;
    document.getElementById("flt").oninput = renderRows;
    document.getElementById("new").onclick = () => openForm(null);
    renderRows();
  }
  function renderRows() {
    const q = (document.getElementById("flt").value || "").toLowerCase();
    const shown = rows.filter((v) => !q || JSON.stringify(v).toLowerCase().includes(q));
    const tb = document.getElementById("rows");
    tb.innerHTML = shown.length
      ? shown
          .map(
            (v, i) => `<tr data-i="${i}">
              ${d.columns.map((c) => `<td class="${c.mono ? "mono" : ""}">${esc(c.render ? c.render(v) : v[c.k])}</td>`).join("")}
              <td class="ops">
                <button data-op="edit">编辑</button>
                <button data-op="del" class="danger">删除</button>
              </td></tr>`
          )
          .join("")
      : `<tr class="empty"><td colspan="${d.columns.length + 1}">暂无数据</td></tr>`;
    for (const tr of tb.querySelectorAll("tr[data-i]")) {
      const v = shown[+tr.dataset.i];
      tr.querySelector('[data-op="edit"]').onclick = () => openForm(v);
      tr.querySelector('[data-op="del"]').onclick = () => del(v);
    }
  }
  function openForm(v) {
    const editing = !!v;
    const f = document.getElementById("form");
    f.classList.remove("hidden");
    const vals = editing ? d.toForm(v) : d.emptyForm();
    f.innerHTML = `
      <h3>${editing ? "编辑 " + esc(d.idLabel(v)) : "新建"}</h3>
      ${d.fields
        .map((fd) => {
          // Primary keys are frozen while editing: changing one would
          // silently create a new object next to the old one.
          const ro = editing && (d.lockKeys || []).includes(fd.k);
          return fieldHtml(fd, vals[fd.k], ro);
        })
        .join("")}
      <div class="row">
        <button id="save" class="primary">保存</button>
        <button id="cancel">取消</button>
        <span id="serr" class="err"></span>
      </div>`;
    document.getElementById("cancel").onclick = () => f.classList.add("hidden");
    const save = async () => {
      const btn = document.getElementById("save");
      if (btn.disabled) return;
      const body = d.collect(f, v);
      const serr = document.getElementById("serr");
      serr.textContent = "";
      if (d.validateCand) {
        try {
          const r = await api("/v1/admin/validate", {
            method: "POST",
            body: d.validateCand(body, v),
          });
          if (!r.valid) {
            serr.textContent = "校验失败：" + r.error;
            return;
          }
        } catch (e) {
          serr.textContent = e.message;
          return;
        }
      }
      btn.disabled = true;
      btn.textContent = "保存中…";
      try {
        const im = v && v.updated_at ? String(v.updated_at) : "";
        const out = await api(d.pathFor(body, v), {
          method: d.methodFor(v),
          body,
          headers: im ? { "If-Match": im } : {},
        });
        if (out && out.warning) {
          flash(p, "已保存但未立即生效：" + out.warning, "warn");
        } else {
          flash(p, "已保存", true);
        }
        f.classList.add("hidden");
        list().catch((e) => flash(p, e.message, false));
      } catch (e) {
        serr.textContent = e.message;
        btn.disabled = false;
        btn.textContent = "保存";
      }
    };
    document.getElementById("save").onclick = save;
    f.onkeydown = (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        save();
      }
      if (e.key === "Escape") {
        f.classList.add("hidden");
        f.onkeydown = null;
      }
    };
    f.scrollIntoView({ block: "nearest" });
  }
  async function del(v) {
    if (!(await confirmDlg("确认删除：" + d.idLabel(v) + " ？"))) return;
    try {
      const im = v.updated_at ? String(v.updated_at) : "";
      const out = await api(d.deletePath(v), { method: "DELETE", headers: im ? { "If-Match": im } : {} });
      if (out && out.warning) {
        flash(p, "已删除但未立即生效：" + out.warning, "warn");
      } else {
        flash(p, "已删除", true);
      }
      list().catch((e) => flash(p, e.message, false));
    } catch (e) {
      flash(p, e.message, false);
    }
  }
  list().catch((e) => flash(p, e.message, false));
}

function fieldHtml(fd, value, ro) {
  const v = value == null ? "" : value;
  const roAttr = ro ? " readonly" : "";
  switch (fd.type) {
    case "list":
      return `<label>${fd.label}（逗号分隔）</label>
        <input data-f="${fd.k}" value="${esc(Array.isArray(v) ? v.join(", ") : v)}"${roAttr}>`;
    case "check":
      return `<label class="chk"><input data-f="${fd.k}" type="checkbox" ${v ? "checked" : ""}> ${fd.label}</label>`;
    case "tri":
      return `<label class="chk">${fd.label}
        <select data-f="${fd.k}">
          <option value="" ${v === null || v === undefined ? "selected" : ""}>未设置（旧配置兼容：允许写）</option>
          <option value="true" ${v === true ? "selected" : ""}>允许写</option>
          <option value="false" ${v === false ? "selected" : ""}>只读</option>
        </select></label>`;
    case "num":
      return `<label>${fd.label}</label><input data-f="${fd.k}" type="number" value="${esc(v)}"${roAttr}>`;
    default:
      return `<label>${fd.label}</label><input data-f="${fd.k}" value="${esc(v)}"${roAttr}>`;
  }
}

function collectFields(form) {
  const out = {};
  for (const el of form.querySelectorAll("[data-f]")) {
    const k = el.dataset.f;
    if (el.type === "checkbox") out[k] = el.checked;
    else if (el.tagName === "SELECT")
      out[k] = el.value === "" ? null : el.value === "true" ? true : el.value === "false" ? false : el.value;
    else out[k] = el.value.trim();
  }
  // Empty strings are kept on purpose: clearing an optional field is an
  // explicit action, and required fields are rejected (400) by the backend.
  return out;
}

// ---------- hosts ----------

function hostPage(p) {
  crudPage(p, {
    key: "hosts",
    title: "主机",
    columns: [
      { k: "id", label: "ID" },
      { k: "name", label: "名称" },
      { k: "address", label: "地址" },
      { k: "user", label: "用户" },
      { label: "认证", render: (v) => (v.auth && v.auth.type ? v.auth.type : "key") },
      { label: "密钥引用", mono: true, render: (v) => (v.auth && (v.auth.key_file || v.auth.password_env)) || "-" },
      { k: "host_key", label: "主机指纹", mono: true, render: (v) => v.host_key || "-" },
      { k: "updated_at", label: "更新", render: fmtTime },
    ],
    fields: [
      { k: "id", label: "ID" },
      { k: "name", label: "名称" },
      { k: "address", label: "地址 (host:port)" },
      { k: "user", label: "用户" },
      { k: "auth_type", label: "认证方式 (key|password)" },
      { k: "key_file", label: "私钥文件路径" },
      { k: "password_env", label: "密码环境变量名" },
      { k: "host_key", label: "主机密钥指纹 (SHA256:…)" },
      { k: "known_hosts", label: "known_hosts 路径" },
    ],
    emptyForm: () => ({ auth_type: "key" }),
    lockKeys: ["id"],
    toForm: (v) => ({
      id: v.id, name: v.name, address: v.address, user: v.user,
      auth_type: (v.auth && v.auth.type) || "key",
      key_file: (v.auth && v.auth.key_file) || "",
      password_env: (v.auth && v.auth.password_env) || "",
      host_key: v.host_key || "", known_hosts: v.known_hosts || "",
    }),
    collect: (f, v) => {
      const c = collectFields(f);
      const body = {
        id: c.id, name: c.name || "", address: c.address, user: c.user,
        host_key: c.host_key || "", known_hosts: c.known_hosts || "",
        auth: { type: c.auth_type || "key" },
      };
      if (body.auth.type === "key") body.auth.key_file = c.key_file || "";
      else body.auth.password_env = c.password_env || "";
      return body;
    },
    methodFor: (v) => (v ? "PUT" : "POST"),
    pathFor: (body, v) =>
      v ? "/v1/admin/hosts/" + encodeURIComponent(body.id) : "/v1/admin/hosts",
    deletePath: (v) => "/v1/admin/hosts/" + encodeURIComponent(v.id),
    idLabel: (v) => v.id,
    validateCand: (body) => ({ host: body }),
  });
}

// ---------- principals ----------

function principalPage(p) {
  crudPage(p, {
    key: "principals",
    title: "主体",
    columns: [
      { k: "name", label: "名称" },
      { label: "可访问主机", render: (v) => (v.hosts || []).join(", ") || "*" },
      { label: "动作", render: (v) => (v.actions || []).join(", ") || "*" },
      { label: "raw", render: (v) => (v.allow_raw ? "√" : "") },
      {
        label: "写权限",
        render: (v) =>
          v.allow_write === false ? "只读" : v.allow_write === true ? "可写" : "默认",
      },
      { k: "updated_at", label: "更新", render: fmtTime },
    ],
    fields: [
      { k: "name", label: "名称" },
      { k: "hosts", label: "主机 (glob，逗号分隔，*=全部，清空=无权限)", type: "list" },
      { k: "actions", label: "动作 (逗号分隔，*=全部，清空=无权限)", type: "list" },
      { k: "allow_raw", label: "允许 raw", type: "check" },
      { k: "allow_write", label: "写权限", type: "tri" },
      { k: "timeout", label: "超时(秒，0=全局)", type: "num" },
      { k: "max_concurrent", label: "并发(0=全局)", type: "num" },
      { k: "rate_per_minute", label: "每分钟限流(0=全局)", type: "num" },
    ],
    emptyForm: () => ({ hosts: "*", actions: "*", allow_write: false }),
    lockKeys: ["name"],
    toForm: (v) => ({
      name: v.name,
      hosts: (v.hosts || []).join(", "),
      actions: (v.actions || []).join(", "),
      allow_raw: !!v.allow_raw,
      allow_write: v.allow_write === null || v.allow_write === undefined ? null : v.allow_write,
      timeout: v.timeout || 0,
      max_concurrent: v.max_concurrent || 0,
      rate_per_minute: v.rate_per_minute || 0,
    }),
    collect: (f, v) => {
      const c = collectFields(f);
      return {
        name: c.name,
        hosts: splitList(c.hosts),
        actions: splitList(c.actions),
        allow_raw: !!c.allow_raw,
        allow_write: c.allow_write, // null | true | false
        timeout: num(c.timeout),
        max_concurrent: num(c.max_concurrent),
        rate_per_minute: num(c.rate_per_minute),
      };
    },
    // The name rides in the URL path; the form supplies it for new rows.
    methodFor: (v) => (v ? "PUT" : "POST"),
    pathFor: (body, v) =>
      "/v1/admin/principals/" + encodeURIComponent(body.name || (v && v.name)),
    deletePath: (v) => "/v1/admin/principals/" + encodeURIComponent(v.name),
    idLabel: (v) => v.name,
    validateCand: (body, v) => ({ principal: { name: body.name, ...body } }),
  });
}

// ---------- tokens ----------

function tokenPage(p) {
  const draw = async () => {
    const [tokens, principals] = await Promise.all([
      api("/v1/admin/tokens"),
      api("/v1/admin/principals"),
    ]);
    p.innerHTML = `
      <div class="hd"><h2>令牌</h2><span class="hint">创建时明文只显示一次，请妥善保存。</span></div>
      <div class="table-wrap"><table><thead><tr><th>ID</th><th>主体</th><th>标签</th><th>哈希</th><th>创建</th><th>状态</th><th>操作</th></tr></thead>
      <tbody>${(tokens || []).length
        ? (tokens || [])
            .map(
              (t) => `<tr>
                <td class="mono" data-copy="${esc(t.id)}">${esc(t.id)}<button class="mini" data-cop="1" title="复制 ID">⧉</button></td>
                <td>${esc(t.principal)}</td><td>${esc(t.label)}</td>
                <td class="mono">${esc(t.hash)}</td><td>${fmtTime(t.created_at)}</td>
                <td>${t.revoked_at ? "已吊销" : "活动"}</td>
                <td class="ops">${t.revoked_at ? "" : `<button data-rev="${t.id}" class="danger">吊销</button>`}</td>
              </tr>`
            )
            .join("")
        : `<tr class="empty"><td colspan="7">暂无令牌</td></tr>`}</tbody></table></div>
      <div class="form">
        <h3>创建令牌</h3>
        <label>主体</label>
        <select id="t-principal">${principals.principals.map((x) => `<option value="${esc(x.name)}">${esc(x.name)}</option>`).join("")}</select>
        <label>标签</label><input id="t-label">
        <button id="t-go" class="primary">创建</button>
      </div>
      <div id="t-out" class="form hidden"><h3>新令牌（仅显示一次）</h3>
        <code id="t-plain" class="mono"></code>
        <div class="row">
          <button id="t-copy">复制</button>
          <button id="t-done" class="primary">已保存，刷新列表</button>
        </div></div>`;
    document.getElementById("t-go").onclick = async () => {
      const out = document.getElementById("t-out");
      const btn = document.getElementById("t-go");
      out.classList.add("hidden");
      document.getElementById("t-plain").textContent = "";
      btn.disabled = true;
      try {
        const r = await api("/v1/admin/tokens", {
          method: "POST",
          body: {
            principal: document.getElementById("t-principal").value,
            label: document.getElementById("t-label").value,
          },
        });
        document.getElementById("t-plain").textContent = r.token;
        // Keep the plaintext visible until the operator confirms it is saved;
        // a list refresh would wipe it from the DOM.
        out.classList.remove("hidden");
        if (r.warning) {
          flash(p, "令牌已创建但未立即生效：" + r.warning, "warn");
        }
      } catch (e) {
        flash(p, e.message, false);
      }
      btn.disabled = false;
    };
    document.getElementById("t-copy").onclick = async () => {
      const ok = await copyText(document.getElementById("t-plain").textContent);
      flash(p, ok ? "已复制到剪贴板" : "复制失败，请手动选择复制", ok);
    };
    document.getElementById("t-done").onclick = () => draw();
    for (const b of p.querySelectorAll("[data-cop]")) {
      b.onclick = async () => {
        const ok = await copyText(b.closest("[data-copy]").dataset.copy);
        flash(p, ok ? "已复制 ID" : "复制失败", ok);
      };
    }
    for (const b of p.querySelectorAll("[data-rev]")) {
      b.onclick = async () => {
        if (!(await confirmDlg("确认吊销该令牌？"))) return;
        const bk = b.disabled;
        if (!bk) b.disabled = true;
        try {
          const out = await api("/v1/admin/tokens/" + b.dataset.rev, { method: "DELETE" });
          if (out && out.warning) {
            flash(p, "已吊销但未立即生效：" + out.warning, "warn");
          } else {
            flash(p, "已吊销", true);
          }
          draw();
        } catch (e) {
          flash(p, e.message, false);
          b.disabled = bk;
        }
      };
    }
  };
  draw().catch((e) => flash(p, e.message, false));
}

// ---------- actions ----------

function actionPage(p) {
  crudPage(p, {
    key: "actions",
    title: "动作",
    map: (x) => ({
      name: x.action.name,
      argv: (x.action.argv || []).join(" "),
      read_only: !!x.action.read_only,
      params_obj: x.action.params || {},
      params: Object.keys(x.action.params || {})
        .map((k) => k + paramHint(x.action.params[k]))
        .join(", "),
      updated_at: x.updated_at,
      _action: x.action,
    }),
    columns: [
      { k: "name", label: "名称" },
      { k: "argv", label: "argv", mono: true },
      { k: "params", label: "参数（约束）" },
      { k: "read_only", label: "只读", render: (v) => (v.read_only ? "√" : "") },
      { k: "updated_at", label: "更新", render: fmtTime },
    ],
    fields: [
      { k: "name", label: "名称" },
      { k: "argv", label: "argv（空格分隔，{{name}} 为参数占位）" },
      { k: "params", label: "参数名（逗号分隔）", type: "list" },
      { k: "read_only", label: "只读动作（写权限主体才可执行非只读）", type: "check" },
    ],
    emptyForm: () => ({}),
    lockKeys: ["name"],
    toForm: (v) => ({
      name: v.name,
      argv: v.argv,
      params: Object.keys(v.params_obj || {}).join(", "),
      read_only: !!v.read_only,
    }),
    collect: (f, v) => {
      const c = collectFields(f);
      const a = {
        name: c.name,
        argv: splitList(c.argv),
        read_only: !!c.read_only,
      };
      const pns = splitList(c.params);
      const prev = (v && v.params_obj) || {};
      if (pns.length) {
        a.params = {};
        for (const pn of pns) {
          // Preserve the stored constraint (enum/regex/maxLen) when editing;
          // only brand-new params fall back to the default.
          a.params[pn] = prev[pn] || { maxLen: 128 };
        }
      }
      return a;
    },
    methodFor: (v) => (v ? "PUT" : "POST"),
    pathFor: (body, v) =>
      v ? "/v1/admin/actions/" + encodeURIComponent(body.name) : "/v1/admin/actions",
    deletePath: (v) => "/v1/admin/actions/" + encodeURIComponent(v.name),
    idLabel: (v) => v.name,
    validateCand: (body) => ({ action: body }),
  });
}

// ---------- settings ----------

function settingsPage(p) {
  // Built-in defaults applied when a key is absent (see config
  // NormalizeExec/applyDefaults). Only keys with safe defaults get a
  // reset button; exec.allow/exec.allowRaw fall back to "off" when
  // unset, so resetting those would disable exec — hint only.
  const DEF = {
    hostKeyPolicy: "strict",
    knownHosts: "",
    "exec.redactMode": "on",
    "exec.timeout": "60",
    "exec.maxOutput": "8388608",
    "exec.maxConcurrent": "5",
    "exec.maxTotalConcurrent": "0",
    "exec.maxHostConcurrent": "0",
    "exec.ratePerMinute": "0",
  };
  const HINT = {
    "exec.allow": "内置默认：未设置 = 关闭 exec",
    "exec.allowRaw": "内置默认：未设置 = 关闭 raw",
  };
  // Values written by a "restore default" button: empty strings are normally
  // skipped on save (empty = keep current), but explicitly set keys are sent
  // through so "clear knownHosts" actually clears it.
  const explicit = new Set();
  const draw = async () => {
    const s = await api("/v1/admin/settings");
    const sm = s.settings || {};
    const keys = [
      ["hostKeyPolicy", "hostKeyPolicy (strict|tofu)"],
      ["knownHosts", "knownHosts 路径"],
      ["exec.allow", "exec.allow (true|false)"],
      ["exec.allowRaw", "exec.allowRaw (true|false)"],
      ["exec.redactMode", "exec.redactMode (on|off)"],
      ["exec.timeout", "exec.timeout 秒"],
      ["exec.maxOutput", "exec.maxOutput 字节"],
      ["exec.maxConcurrent", "exec.maxConcurrent"],
      ["exec.maxTotalConcurrent", "exec.maxTotalConcurrent（0=不限）"],
      ["exec.maxHostConcurrent", "exec.maxHostConcurrent（0=不限）"],
      ["exec.ratePerMinute", "exec.ratePerMinute（0=不限）"],
    ];
    p.innerHTML = `
      <div class="hd"><h2>设置</h2></div>
      <p class="hint">留空 = 保持当前值；「恢复默认」填入未设置该键时网关生效的值（knownHosts 为清空）。</p>
      <form id="sf">
        ${keys
          .map(
            ([k, label]) => `
        <div class="srow">
          <label>${label}${
            DEF[k] !== undefined
              ? `（默认 ${DEF[k] === "" ? "清空" : esc(DEF[k])}）`
              : HINT[k] ? `（${HINT[k]}）` : ""
          }</label>
          <div class="row">
            <input name="${k}" value="${esc(sm[k] == null ? "" : sm[k])}">
            ${DEF[k] !== undefined ? `<button type="button" data-def="${esc(DEF[k])}">恢复默认</button>` : ""}
          </div>
        </div>`
          )
          .join("")}
        <div class="row"><button class="primary">保存</button><span id="serr" class="err"></span></div>
      </form>`;
    for (const b of p.querySelectorAll("[data-def]")) {
      b.onclick = () => {
        const input = b.parentElement.querySelector("input");
        input.value = b.dataset.def;
        if (b.dataset.def === "") explicit.add(input.name);
        input.focus();
      };
    }
    const form = document.getElementById("sf");
    form.onsubmit = async (e) => {
      e.preventDefault();
      const btn = form.querySelector("button.primary");
      btn.disabled = true;
      btn.textContent = "保存中…";
      const body = {};
      for (const el of e.target.querySelectorAll("input[name]")) {
        const v = el.value.trim();
        if (v !== "" || explicit.has(el.name)) body[el.name] = v;
      }
      try {
        const out = await api("/v1/admin/settings", { method: "PUT", body });
        if (out && out.warning) {
          flash(p, "已保存但未立即生效：" + out.warning, "warn");
        } else {
          flash(p, "已保存", true);
        }
        draw();
      } catch (err) {
        document.getElementById("serr").textContent = err.message;
        btn.disabled = false;
        btn.textContent = "保存";
      }
    };
  };
  draw().catch((e) => flash(p, e.message, false));
}

// ---------- audit dashboard (stats) ----------

// barChart renders an inline-SVG column chart (zero deps). `series` is
// oldest-first [{ts, total, denied}]; click a column to filter the list
// to that bucket.
function barChart(el, series, bucket, onSelect) {
  const W = 640, H = 132, pad = 6, axis = 16;
  // Very long windows (hundreds of day buckets) would overflow the 640px
  // viewBox, so keep the most recent 300 columns.
  if (series.length > 300) series = series.slice(-300);
  const n = Math.max(series.length, 1);
  const gap = Math.min(6, 40 / n);
  const bw = Math.max(2, Math.min(24, (W - pad * 2 - gap * (n - 1)) / n));
  const max = Math.max(1, ...series.map((p) => p.total));
  const span = bucket === "day" ? 86400000 : 3600000;
  let cols = "";
  series.forEach((p, i) => {
    const x = pad + i * (bw + gap);
    const hT = Math.round((p.total / max) * (H - axis));
    const hD = Math.round((p.denied / max) * (H - axis));
    const label =
      bucket === "day"
        ? new Date(p.ts).toLocaleDateString()
        : new Date(p.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const showTick = n <= 12 || i % Math.ceil(n / 6) === 0 || i === n - 1;
    cols += `
      <g data-b="${p.ts}" style="cursor:pointer">
        <title>${new Date(p.ts).toLocaleString()}：执行 ${p.total}，拒绝 ${p.denied}</title>
        <rect x="${x}" y="${H - axis - hT}" width="${bw}" height="${hT}" rx="1"
          fill="var(--accent)" opacity="0.5"></rect>
        ${p.denied
          ? `<rect x="${x}" y="${H - axis - hD}" width="${bw}" height="${hD}" rx="1" fill="var(--err)" opacity="0.9"></rect>`
          : ""}
        ${showTick
          ? `<text x="${x + bw / 2}" y="${H - 2}" text-anchor="middle" font-size="10" fill="var(--muted)">${label}</text>`
          : ""}
      </g>`;
  });
  el.innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" width="100%" style="max-width:${W}px" role="img"
      aria-label="执行/拒绝趋势${onSelect ? "（点击柱筛选该时间段）" : ""}">${cols}</svg>
    ${onSelect ? '<p class="hint">灰=执行总量，红=其中被策略拒绝；点击某柱按该时段筛选列表/导出。</p>' : ""}`;
  for (const g of el.querySelectorAll("g[data-b]")) {
    g.onclick = () =>
      onSelect &&
      onSelect(Number(g.dataset.b), Number(g.dataset.b) + span - 1);
  }
}

async function auditDashboard(qs) {
  const box = document.getElementById("stats");
  if (!box) return;
  box.innerHTML = '<p class="hint">加载统计…</p>';
  try {
    const st = await api("/v1/admin/audit/stats?" + qs);
    const t = st.totals || {};
    const total = t.total || 0;
    const pct = (x) => (total ? Math.round((x / total) * 100) + "%" : "-");
    const lat = total ? ((t.p95_ms || 0) / 1000).toFixed(1) + "s" : "-";
    const topHtml = (label, rows) =>
      (rows || []).length
        ? `<div class="topbox"><h4>${label}</h4>${rows
            .map((r) => {
              const w = Math.round((r.total / (rows[0].total || 1)) * 100);
              return `<div class="toprow"><span class="k">${esc(r.key)}</span>
                <span class="bar" style="width:${w}%"></span>
                <span class="n">${r.total}</span></div>`;
            })
            .join("")}</div>`
        : "";
    box.innerHTML = `
      <div class="cards">
        <div class="card"><div class="n">${total}</div>执行（窗口内）</div>
        <div class="card"><div class="n">${pct(t.denied)}</div>拒绝率</div>
        <div class="card"><div class="n">${pct(t.failed)}</div>失败率（占总执行）</div>
        <div class="card"><div class="n">${lat}</div>p95 耗时</div>
      </div>
      <h3>趋势（${st.bucket === "day" ? "按天" : "按小时"}）</h3>
      <div id="chart"></div>
      <div class="tops">
        ${topHtml("主体", st.top && st.top.principals)}
        ${topHtml("主机", st.top && st.top.hosts)}
        ${topHtml("动作", st.top && st.top.actions)}
        ${topHtml("拒绝原因", st.top && st.top.reasons)}
      </div>`;
    const series = (st.series || []).slice().reverse(); // oldest first
    const chartEl = document.getElementById("chart");
    // Clicking a column applies that bucket as the time range of the list,
    // export and the next stats round (single source: the hash query).
    barChart(chartEl, series, st.bucket, (since, until) => {
      const ns = new URLSearchParams(qs);
      ns.set("since", String(since));
      ns.set("until", String(until));
      location.hash = "#/audit?" + ns.toString();
    });
  } catch (e) {
    box.innerHTML = '<p class="hint">统计不可用：' + esc(e.message) + "</p>";
  }
}

// ---------- audit ----------

function auditPage(p) {
  const PAGE = 50;
  const qs = location.hash.split("?")[1] || "";
  const f = new URLSearchParams(qs);
  let recs = [];
  let offset = 0;
  let total = 0;

  function detailHtml(r) {
    const badges =
      (r.timed_out ? '<span class="badge warn">超时</span>' : "") +
      (r.truncated ? '<span class="badge warn">输出截断</span>' : "") +
      (r.denied ? '<span class="badge err">已拒绝</span>' : "");
    return `
      <div class="kvgrid">
        <div><div class="k">session</div><div class="mono">${esc(r.session_id)} <button class="mini" data-cop="${esc(r.session_id)}" title="复制完整 session">⧉</button></div></div>
        <div><div class="k">principal</div><div>${esc(r.principal)}</div></div>
        <div><div class="k">host</div><div class="mono">${esc(r.host_id)} <span class="muted">(${esc(r.address)})</span></div></div>
        <div><div class="k">模式/动作</div><div>${esc(r.mode)} / ${esc(r.action || "-")}</div></div>
        <div><div class="k">exit</div><div>${esc(r.exit_code)} ${badges}</div></div>
        <div><div class="k">耗时</div><div>${r.duration_ms} ms（stdout ${fmtBytes(r.stdout_bytes)} / stderr ${fmtBytes(r.stderr_bytes)}）</div></div>
        <div class="span2"><div class="k">拒绝原因</div><div>${esc(r.reason || "-")}</div></div>
      </div>
      <div class="outgrid">
        <pre class="mono">${esc(r.stdout || "(stdout 未保存)")}</pre>
        <pre class="mono">${esc(r.stderr || "(stderr 未保存)")}</pre>
      </div>`;
  }

  const draw = async (loadMore) => {
    if (!loadMore) {
      recs = [];
      offset = 0;
    }
    const url = `/v1/admin/audit?limit=${PAGE}&offset=${offset}` + (qs ? "&" + qs : "");
    const data = await api(url);
    const batch = data.records || [];
    total = data.total;
    recs = loadMore ? recs.concat(batch) : batch;
    offset += batch.length;

    const since = f.get("since") || "";
    const until = f.get("until") || "";
    const rowHtml = recs
      .map((r, i) => {
        const cls = r.denied ? "row-denied" : Number(r.exit_code) > 0 ? "row-fail" : "";
        return `
          <tr class="${cls}">
            <td>${new Date(r.ts).toLocaleString()}</td>
            <td class="mono">${esc((r.session_id || "").slice(0, 8))}</td>
            <td>${esc(r.principal)}</td><td>${esc(r.host_id)}</td>
            <td class="mono">${esc(r.command)}</td>
            <td>${esc(r.exit_code)}</td><td>${esc(r.phase)}</td>
            <td>${r.denied ? "是" : ""}</td>
            <td>${esc(r.reason || "")}</td><td>${r.duration_ms}</td>
            <td><button data-i="${i}">详情</button></td>
          </tr>
          <tr class="detail hidden" id="d${i}"><td colspan="11"><div>${detailHtml(r)}</div></td></tr>`;
      })
      .join("");

    p.innerHTML = `
      <div class="hd"><h2>审计</h2><button id="export" class="primary">导出 CSV</button></div>
      <div class="filters">
        <input id="fp" placeholder="principal" value="${esc(f.get("principal") || "")}">
        <input id="fh" placeholder="host_id" value="${esc(f.get("host_id") || "")}">
        <select id="fd">
          <option value="">denied=全部</option>
          <option value="true" ${f.get("denied") === "true" ? "selected" : ""}>denied</option>
          <option value="false" ${f.get("denied") === "false" ? "selected" : ""}>非 denied</option>
        </select>
        <select id="fp2">
          <option value="">phase=全部</option>
          <option value="final" ${f.get("phase") === "final" ? "selected" : ""}>final</option>
          <option value="pending" ${f.get("phase") === "pending" ? "selected" : ""}>pending</option>
        </select>
        <select id="ft">
          <option value="">时间=全部</option>
          <option value="3600000">近 1 小时</option>
          <option value="86400000">近 24 小时</option>
          <option value="604800000">近 7 天</option>
          <option value="custom" ${since || until ? "selected" : ""}>自定义…</option>
        </select>
        <button id="fq">筛选</button>
      </div>
      <div id="tcustom" class="filters ${since ? "" : "hidden"}">
        <input type="datetime-local" id="tfrom" step="1">
        <input type="datetime-local" id="tto" step="1">
      </div>
      <p class="hint">${total === 0 ? "暂无记录" : `共 ${total} 条（已显示 ${recs.length}）`}</p>
      ${offset < total ? '<button id="more">加载更多</button><br>' : ""}
      <div id="stats"></div>
      <div class="table-wrap"><table><thead><tr><th>时间</th><th>session</th><th>principal</th><th>host</th><th>命令</th>
        <th>exit</th><th>phase</th><th>denied</th><th>原因</th><th>耗时ms</th><th></th></tr></thead>
      <tbody>${rowHtml || '<tr class="empty"><td colspan="11">暂无记录</td></tr>'}</tbody></table></div>`;

    for (const b of p.querySelectorAll("[data-i]")) {
      b.onclick = () => {
        const d = document.getElementById("d" + b.dataset.i);
        if (!d.classList.contains("hidden")) return d.classList.add("hidden");
        d.classList.remove("hidden");
      };
    }
    for (const b of p.querySelectorAll("[data-cop]")) {
      b.onclick = async () => {
        const ok = await copyText(b.dataset.cop);
        flash(p, ok ? "已复制 session_id" : "复制失败", ok);
      };
    }
    const more = document.getElementById("more");
    if (more) more.onclick = () => draw(true).catch((e) => flash(p, e.message, false));
    // The dashboard is re-rendered on every draw (same filter window, same
    // stats URL); this also restores it after load-more rewrites the DOM.
    auditDashboard(qs);

    const fillCustom = () => {
      const set = (id, ms) => {
        const x = document.getElementById(id);
        x.value = ms ? toLocalInput(ms) : "";
      };
      set("tfrom", since ? Number(since) : Date.now() - 86400000);
      set("tto", until ? Number(until) : "");
    };
    if (since || until) fillCustom();
    document.getElementById("ft").onchange = (e) =>
      document.getElementById("tcustom").classList.toggle("hidden", e.target.value !== "custom");
    document.getElementById("fq").onclick = () => {
      const ns = new URLSearchParams();
      const fp = document.getElementById("fp").value.trim();
      const fh = document.getElementById("fh").value.trim();
      const fd = document.getElementById("fd").value;
      const fp2 = document.getElementById("fp2").value;
      const ft = document.getElementById("ft").value;
      if (fp) ns.set("principal", fp);
      if (fh) ns.set("host_id", fh);
      if (fd) ns.set("denied", fd);
      if (fp2) ns.set("phase", fp2);
      if (ft === "custom") {
        const from = document.getElementById("tfrom").value;
        const to = document.getElementById("tto").value;
        if (from) ns.set("since", String(new Date(from).getTime()));
        if (to) ns.set("until", String(new Date(to).getTime()));
      } else if (ft) {
        // Quick range: stored as absolute unix-ms "N ago" at click time.
        ns.set("since", String(Date.now() - Number(ft)));
      }
      // The hashchange handler re-renders the page with the new filter; this
      // keeps the accumulated list consistent.
      location.hash = "#/audit?" + ns.toString();
    };
    document.getElementById("export").onclick = async () => {
      // The export endpoint requires the Bearer header, so fetch it and save
      // the blob instead of navigating (a top-level navigation cannot carry
      // the header and would 401).
      const token = sessionStorage.getItem(TOKEN_KEY);
      try {
        const res = await fetch("/v1/admin/audit/export?" + qs, {
          headers: { Authorization: "Bearer " + token },
        });
        if (!res.ok) throw new Error("HTTP " + res.status);
        const blob = await res.blob();
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "aigate-audit.csv";
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      } catch (e) {
        flash(p, "导出失败：" + e.message, false);
      }
    };
  };
  draw().catch((e) => flash(p, e.message, false));
}

function toLocalInput(ms) {
  const d = new Date(ms - new Date().getTimezoneOffset() * 60000);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

// ---------- changes ----------

function changesPage(p) {
  let limit = 100;
  const draw = async () => {
    const data = await api("/v1/admin/changes?limit=" + limit);
    const ch = data.changes || [];
    p.innerHTML = `
      <div class="hd"><h2>配置变更</h2></div>
      <div class="table-wrap"><table><thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>对象</th><th>ID</th></tr></thead>
      <tbody>${ch.length
        ? ch
            .map(
              (c) => `<tr><td>${fmtTime(c.ts)}</td><td>${esc(c.actor)}</td><td>${esc(c.action)}</td>
                <td>${esc(c.entity)}</td><td class="mono">${esc(c.entity_id)}</td></tr>`
            )
            .join("")
        : '<tr class="empty"><td colspan="5">暂无变更</td></tr>'}</tbody></table></div>
      ${ch.length >= limit ? '<button id="cmore">加载更多</button>' : ""}`;
    const m = document.getElementById("cmore");
    if (m)
      m.onclick = () => {
        limit += 100;
        draw().catch((e) => flash(p, e.message, false));
      };
  };
  draw().catch((e) => flash(p, e.message, false));
}

// ---------- overview ----------

function overviewPage(p) {
  Promise.all([
    api("/v1/admin/hosts"),
    api("/v1/admin/principals"),
    api("/v1/admin/tokens"),
    api("/v1/admin/actions"),
    api("/v1/admin/changes?limit=5"),
    // Stats are a pure enhancement: their failure must not take the whole
    // overview page down with them.
    api("/v1/admin/audit/stats").catch(() => null),
  ])
    .then(([h, pr, tk, ac, ch, st]) => {
      const t = (st && st.totals) || {};
      const total = t.total || 0;
      const denied = t.denied || 0;
      const p95 = total ? ((t.p95_ms || 0) / 1000).toFixed(1) + "s" : "-";
      const statsBlock = st
        ? `
        <h3>近 24h 执行 <a href="#/audit" class="muted" style="font-size:12px">查看审计 →</a></h3>
        <div class="cards">
          <div class="card"><div class="n">${total}</div>执行</div>
          <div class="card"><div class="n">${denied}</div>策略拒绝</div>
          <div class="card"><div class="n">${p95}</div>p95 耗时</div>
        </div>
        <div id="ovchart"></div>`
        : '<p class="hint">统计暂不可用（不影响配置管理）</p>';
      p.innerHTML = `
        <div class="hd"><h2>概览</h2></div>
        <div class="cards">
          <a class="card" href="#/hosts"><div class="n">${h.hosts.length}</div>主机</a>
          <a class="card" href="#/principals"><div class="n">${pr.principals.length}</div>主体</a>
          <a class="card" href="#/tokens"><div class="n">${tk.tokens.filter((t) => !t.revoked_at).length}</div>活动令牌</a>
          <a class="card" href="#/actions"><div class="n">${ac.actions.length}</div>动作</a>
        </div>
        ${statsBlock}
        <h3>最近变更</h3>
        <div class="table-wrap"><table><tbody>${(ch.changes || [])
          .map(
            (c) =>
              `<tr><td>${fmtTime(c.ts)}</td><td>${esc(c.actor)}</td><td>${esc(c.action)}</td>
               <td>${esc(c.entity)} ${esc(c.entity_id)}</td></tr>`
          )
          .join("") || '<tr class="empty"><td colspan="4">暂无变更</td></tr>'}</tbody></table></div>`;
      if (st) {
        const chartEl = document.getElementById("ovchart");
        if (chartEl && st.series && st.series.length) {
          barChart(chartEl, st.series.slice().reverse(), st.bucket || "hour", null);
        }
      }
    })
    .catch((e) => flash(p, e.message, false));
}

// ---------- router ----------

function render() {
  const root = document.getElementById("app");
  const hash = location.hash || "#/hosts";
  const name = hash.replace(/^#\//, "").split("?")[0] || "hosts";
  if (name === "login" || !sessionStorage.getItem(TOKEN_KEY)) {
    renderLogin(root);
    return;
  }
  const page = shell(root, PAGES.some(([k]) => k === name) ? name : "hosts");
  switch (name) {
    case "overview": overviewPage(page); break;
    case "hosts": hostPage(page); break;
    case "principals": principalPage(page); break;
    case "tokens": tokenPage(page); break;
    case "actions": actionPage(page); break;
    case "settings": settingsPage(page); break;
    case "audit": auditPage(page); break;
    case "changes": changesPage(page); break;
    default: hostPage(page);
  }
}

window.addEventListener("hashchange", () => {
  cancelOpenConfirms();
  render();
});
if (document.readyState === "loading")
  document.addEventListener("DOMContentLoaded", render);
else render();
