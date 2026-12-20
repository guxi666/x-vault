(() => {
  "use strict";

  const BASE = window.location.pathname.replace(/\/+$/, "");
  const api = (path) => `${BASE}/api${path}`;

  const state = {
    inbounds: [],
    settings: null,
    status: null,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function toast(msg, type = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = msg;
    $("#toast-container").appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  async function request(path, opts = {}) {
    const res = await fetch(api(path), {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `请求失败 (${res.status})`);
      err.data = data;
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function applyTheme(theme) {
    let resolved = theme;
    if (!resolved || resolved === "system") {
      resolved = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    }
    document.documentElement.setAttribute("data-theme", resolved);
    localStorage.setItem("xvault_theme", resolved);
  }

  function formatUptime(sec) {
    if (!sec || sec < 60) return `${sec || 0} 秒`;
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}天 ${h}时`;
    if (h > 0) return `${h}时 ${m}分`;
    return `${m} 分钟`;
  }

  async function copyText(text, label = "已复制到剪贴板") {
    try {
      await navigator.clipboard.writeText(text);
      toast(label);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      toast(label);
    }
  }

  function switchTab(tab) {
    $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    $$(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${tab}`));
    if (tab === "dashboard") loadDashboard();
    if (tab === "inbounds") loadInbounds();
    if (tab === "security") loadSettings();
    if (tab === "xray") loadXrayConfig();
  }

  function openModal(id) {
    $(`#${id}`).classList.remove("hidden");
  }
  function closeModal(id) {
    $(`#${id}`).classList.add("hidden");
  }

  // ---------- Auth ----------
  async function checkAuth() {
    applyTheme(localStorage.getItem("xvault_theme") || "system");
    try {
      const me = await request("/auth/me");
      $("#panel-ver").textContent = `v${me.version || "1.0.0"}`;
      if (me.authenticated) {
        $("#login-view").classList.add("hidden");
        $("#app-view").classList.remove("hidden");
        await Promise.all([loadDashboard(), loadSettings()]);
      } else {
        $("#app-view").classList.add("hidden");
        $("#login-view").classList.remove("hidden");
        $("#login-totp-wrap").classList.toggle("hidden", !me.totp_enabled);
      }
    } catch (e) {
      toast(e.message, "err");
    }
  }

  $("#login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#login-error").classList.add("hidden");
    try {
      await request("/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: $("#login-user").value.trim(),
          password: $("#login-pass").value,
          totp_code: $("#login-totp").value.trim(),
        }),
      });
      $("#login-pass").value = "";
      $("#login-totp").value = "";
      await checkAuth();
    } catch (err) {
      if (err.data && err.data.require_totp) {
        $("#login-totp-wrap").classList.remove("hidden");
        $("#login-totp").focus();
      }
      $("#login-error").textContent = err.message;
      $("#login-error").classList.remove("hidden");
    }
  });

  $("#logout-btn").addEventListener("click", async () => {
    await request("/auth/logout", { method: "POST" }).catch(() => {});
    await checkAuth();
  });

  $("#theme-toggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "light";
    applyTheme(cur === "dark" ? "light" : "dark");
  });

  $$(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  $$("[data-close]").forEach((el) => {
    el.addEventListener("click", () => closeModal(el.dataset.close));
  });

  // ---------- Dashboard ----------
  async function loadDashboard() {
    try {
      const data = await request("/status");
      const st = data.status;
      state.status = st;

      $("#m-xray-state").innerHTML = st.xray_running
        ? `<span class="badge badge-ok">运行中 (PID ${st.xray_pid})</span>`
        : `<span class="badge badge-warn">未运行</span>`;
      $("#m-xray-ver").textContent = st.xray_version || "未检测到内核";
      $("#m-inbounds").textContent = `${st.total_inbounds} 个`;
      $("#m-active").textContent = `已启用 ${st.active_inbounds} 个入站`;
      $("#m-mem").textContent = st.sys_mem_total_mb > 0
        ? `${st.sys_mem_percent.toFixed(1)}% · ${st.mem_alloc_mb.toFixed(1)} MB`
        : `面板 ${st.mem_alloc_mb.toFixed(1)} MB`;
      $("#m-load").textContent = `负载: ${st.load_avg}`;
      $("#m-uptime").textContent = formatUptime(st.uptime_seconds);
      $("#m-os").textContent = `${st.os}/${st.arch} · ${st.num_cpu} 核`;

      const items = [
        {
          title: "面板暴露面",
          ok: st.listen_mode === "local-ssh",
          val: st.listen_mode === "local-ssh" ? "仅本地 127.0.0.1（SSH 隧道）" : "公网监听（建议配 HTTPS）",
        },
        {
          title: "隐私访问日志",
          ok: st.privacy_no_log,
          val: st.privacy_no_log ? "已关闭（零访问记录）" : "已开启（建议关闭）",
        },
        {
          title: "2FA 双因素认证",
          ok: st.totp_enabled,
          val: st.totp_enabled ? "已开启 TOTP 保护" : "未开启（建议开启）",
        },
        {
          title: "面板 HTTPS 证书",
          ok: st.listen_mode === "local-ssh" || st.tls_mode !== "off",
          val: st.tls_mode === "autocert" ? "自动 ACME 签发" : st.tls_mode === "custom" ? "自定义证书" : "本地隧道加密",
        },
      ];
      $("#posture-grid").innerHTML = items.map((it) => `
        <div class="posture-item">
          <div class="posture-title">${it.title}</div>
          <div class="posture-val">
            <span class="badge ${it.ok ? "badge-ok" : "badge-warn"}">${it.val}</span>
          </div>
        </div>
      `).join("");

      const errEl = $("#xray-err-banner");
      if (data.last_err) {
        errEl.textContent = `提示：${data.last_err}`;
        errEl.classList.remove("hidden");
      } else {
        errEl.classList.add("hidden");
      }
    } catch (e) {
      toast(e.message, "err");
    }
  }

  $("#btn-restart-xray").addEventListener("click", async () => {
    try {
      await request("/xray/restart", { method: "POST" });
      toast("Xray 配置已重载");
      await loadDashboard();
    } catch (e) {
      toast(e.message, "err");
    }
  });

  $("#btn-copy-sub").addEventListener("click", async () => {
    if (!state.settings) await loadSettings();
    if (!state.settings || !state.settings.sub_enabled) {
      toast("请先在「安全与证书」中启用多设备订阅链接", "err");
      return;
    }
    const url = `${window.location.origin}/sub/${state.settings.sub_token}`;
    copyText(url, "多设备通用订阅链接已复制");
  });

  // ---------- Inbounds ----------
  async function loadInbounds() {
    try {
      const data = await request("/inbounds");
      state.inbounds = data.inbounds || [];
      renderInbounds();
    } catch (e) {
      toast(e.message, "err");
    }
  }

  function renderInbounds() {
    const box = $("#inbounds-list");
    if (!state.inbounds.length) {
      box.innerHTML = `
        <div class="empty-state">
          <h3>还没有代理入站</h3>
          <p class="muted small mt-6">推荐点击右上角「+ 一键新建 VLESS-WS-TLS」，已绑定域名会自动填入证书与密钥，单节点天然支持多端共用。</p>
        </div>`;
      return;
    }
    box.innerHTML = state.inbounds.map((inb) => {
      const extra = inb.network === "ws" && inb.ws_path
        ? `<span class="muted small">路径 <strong class="mono">${escapeHtml(inb.ws_path)}</strong></span>`
        : (inb.sni ? `<span class="muted small">SNI <strong>${escapeHtml(inb.sni)}</strong></span>` : "");
      return `
        <div class="inbound-card">
          <div>
            <div class="inbound-title">
              <span>${escapeHtml(inb.remark || inb.tag)}</span>
              <span class="badge ${inb.enabled ? "badge-ok" : "badge-danger"}">${inb.enabled ? "已启用" : "已停用"}</span>
            </div>
            <div class="inbound-meta">
              <span class="badge badge-info">${(inb.protocol || "").toUpperCase()}</span>
              <span class="badge badge-ok">${(inb.security || "none").toUpperCase()}</span>
              <span class="muted small">端口 <strong>${inb.port}</strong></span>
              <span class="muted small">传输 <strong>${(inb.network || "ws").toUpperCase()}</strong></span>
              ${extra}
            </div>
          </div>
          <div class="actions">
            <button class="btn btn-primary btn-sm" data-act="share" data-id="${inb.id}">二维码 / 链接</button>
            <button class="btn btn-secondary btn-sm" data-act="edit" data-id="${inb.id}">编辑</button>
            <button class="btn btn-danger btn-sm" data-act="del" data-id="${inb.id}">删除</button>
          </div>
        </div>`;
    }).join("");

    box.querySelectorAll("button[data-act]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.id;
        const act = btn.dataset.act;
        if (act === "share") openShareModal(id);
        if (act === "edit") openInboundEditor(state.inbounds.find((x) => x.id === id));
        if (act === "del") deleteInbound(id);
      });
    });
  }

  function escapeHtml(s) {
    return String(s || "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
  }

  function autoFillTLSFromSettings() {
    const s = state.settings;
    if (!s || !s.auto_cert_file) return;
    if (!$("#in-sni").value.trim() && s.auto_sni) $("#in-sni").value = s.auto_sni;
    if (!$("#in-cert").value.trim()) $("#in-cert").value = s.auto_cert_file;
    if (!$("#in-key").value.trim()) $("#in-key").value = s.auto_key_file || s.auto_cert_file;
  }

  function updateProtocolSections() {
    const proto = $("#in-protocol").value;
    const net = $("#in-network").value;
    const sec = $("#in-security").value;
    const isPlainProxy = proto === "socks" || proto === "http";
    $("#sec-reality").classList.toggle("hidden", sec !== "reality" || isPlainProxy);
    $("#sec-tls").classList.toggle("hidden", sec !== "tls" || isPlainProxy);
    $("#sec-transport").classList.toggle("hidden", net === "tcp" || isPlainProxy);
    $("#sec-ss").classList.toggle("hidden", proto !== "shadowsocks");
    $("#sec-cred").classList.toggle("hidden", proto === "shadowsocks");
    const needFlow = proto === "vless" && net === "tcp" && (sec === "reality" || sec === "tls");
    $("#in-flow-wrap").classList.toggle("hidden", !needFlow);
    if (!needFlow) {
      $("#in-client-flow").value = "";
    }
    if (sec === "tls") {
      autoFillTLSFromSettings();
    }
  }

  ["#in-protocol", "#in-network", "#in-security"].forEach((s) => {
    $(s).addEventListener("change", updateProtocolSections);
  });

  $("#btn-gen-cred").addEventListener("click", async () => {
    const keys = await request("/inbounds/reality-keys", { method: "POST" });
    $("#in-client-id").value = keys.uuid;
    toast("已生成新的连接凭证");
  });

  $("#btn-gen-reality").addEventListener("click", async () => {
    const keys = await request("/inbounds/reality-keys", { method: "POST" });
    $("#in-reality-priv").value = keys.private_key;
    $("#in-reality-pub").value = keys.public_key;
    $("#in-reality-sid").value = keys.short_id;
    toast("已生成新的 X25519 REALITY 密钥对");
  });

  $("#in-reality-preset").addEventListener("change", () => {
    const dom = $("#in-reality-preset").value;
    if (!dom) return;
    $("#in-reality-dest").value = `${dom}:443`;
    $("#in-reality-sni").value = dom;
  });

  function pickAvailableCFPort() {
    const used = new Set(state.inbounds.map((x) => x.port));
    if (state.settings?.port) used.add(state.settings.port);
    const cfPorts = [8443, 2053, 2083, 2087, 2096, 443];
    for (const p of cfPorts) {
      if (!used.has(p)) return p;
    }
    return 10000 + Math.floor(Math.random() * 40000);
  }

  async function openInboundEditor(existing, quickWS = false) {
    if (!state.settings) await loadSettings();
    $("#inbound-modal-title").textContent = existing ? "编辑入站节点" : (quickWS ? "一键新建 VLESS-WS-TLS" : "新建自定义入站");
    if (existing) {
      $("#in-id").value = existing.id;
      $("#in-remark").value = existing.remark || "";
      $("#in-port").value = existing.port;
      $("#in-protocol").value = existing.protocol || "vless";
      $("#in-network").value = existing.network || "ws";
      $("#in-security").value = existing.security || "tls";
      $("#in-reality-dest").value = existing.reality?.dest || "addons.mozilla.org:443";
      $("#in-reality-sni").value = (existing.reality?.server_names || ["addons.mozilla.org"])[0];
      $("#in-reality-priv").value = existing.reality?.private_key || "";
      $("#in-reality-pub").value = existing.reality?.public_key || "";
      $("#in-reality-sid").value = (existing.reality?.short_ids || [""])[0];
      $("#in-reality-fp").value = existing.reality?.fingerprint || "chrome";
      $("#in-sni").value = existing.sni || "";
      $("#in-cert").value = existing.cert_file || "";
      $("#in-key").value = existing.key_file || "";
      $("#in-path").value = existing.network === "grpc" ? (existing.grpc_service || "") : (existing.ws_path || "");
      $("#in-wshost").value = existing.ws_host || "";
      $("#in-ss-method").value = existing.ss_method || "2022-blake3-aes-128-gcm";
      $("#in-ss-pwd").value = existing.ss_password || "";
      $("#in-enabled").checked = !!existing.enabled;
      $("#in-sniffing").checked = existing.sniffing !== false;
      const firstClient = (existing.clients || [])[0] || {};
      $("#in-client-id").value = firstClient.id || "";
      $("#in-client-flow").value = firstClient.flow || "";
    } else {
      const keys = await request("/inbounds/reality-keys", { method: "POST" });
      const randPath = `/ws-${keys.short_id.slice(0, 6)}`;
      $("#in-id").value = "";
      $("#in-remark").value = quickWS ? "主力-VLESS-WS" : "新节点";
      $("#in-port").value = quickWS ? pickAvailableCFPort() : (10000 + Math.floor(Math.random() * 40000));
      $("#in-protocol").value = "vless";
      $("#in-network").value = "ws";
      $("#in-security").value = "tls";
      $("#in-reality-dest").value = "addons.mozilla.org:443";
      $("#in-reality-sni").value = "addons.mozilla.org";
      $("#in-reality-preset").value = "addons.mozilla.org";
      $("#in-reality-priv").value = keys.private_key;
      $("#in-reality-pub").value = keys.public_key;
      $("#in-reality-sid").value = keys.short_id;
      $("#in-reality-fp").value = "chrome";
      $("#in-sni").value = state.settings?.auto_sni || "";
      $("#in-cert").value = state.settings?.auto_cert_file || "";
      $("#in-key").value = state.settings?.auto_key_file || "";
      $("#in-path").value = randPath;
      $("#in-wshost").value = "";
      $("#in-ss-pwd").value = keys.ss_key;
      $("#in-enabled").checked = true;
      $("#in-sniffing").checked = true;
      $("#in-client-id").value = keys.uuid;
      $("#in-client-flow").value = "";
    }
    updateProtocolSections();
    openModal("inbound-modal");
  }

  $("#btn-quick-ws").addEventListener("click", () => openInboundEditor(null, true));
  $("#btn-new-inbound").addEventListener("click", () => openInboundEditor(null, false));

  $("#inbound-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = $("#in-id").value;
    const proto = $("#in-protocol").value;
    const net = $("#in-network").value;
    const sec = $("#in-security").value;
    const credId = $("#in-client-id").value.trim();
    const flow = (proto === "vless" && net === "tcp" && (sec === "reality" || sec === "tls"))
      ? $("#in-client-flow").value.trim()
      : "";
    const clients = proto === "shadowsocks"
      ? []
      : [{ id: credId, email: "default", flow, enabled: true }];

    const payload = {
      remark: $("#in-remark").value.trim(),
      port: Number($("#in-port").value),
      protocol: proto,
      network: net,
      security: sec,
      ws_path: net === "ws" || net === "xhttp" ? $("#in-path").value.trim() : "",
      ws_host: $("#in-wshost").value.trim(),
      grpc_service: net === "grpc" ? $("#in-path").value.trim() : "",
      sni: $("#in-sni").value.trim(),
      cert_file: $("#in-cert").value.trim(),
      key_file: $("#in-key").value.trim(),
      ss_method: $("#in-ss-method").value,
      ss_password: $("#in-ss-pwd").value.trim(),
      enabled: $("#in-enabled").checked,
      sniffing: $("#in-sniffing").checked,
      reality: {
        dest: $("#in-reality-dest").value.trim(),
        server_names: [$("#in-reality-sni").value.trim()],
        private_key: $("#in-reality-priv").value.trim(),
        public_key: $("#in-reality-pub").value.trim(),
        short_ids: [$("#in-reality-sid").value.trim()],
        fingerprint: $("#in-reality-fp").value,
      },
      clients,
    };

    try {
      const res = id
        ? await request(`/inbounds/${id}`, { method: "PUT", body: JSON.stringify(payload) })
        : await request("/inbounds", { method: "POST", body: JSON.stringify(payload) });
      closeModal("inbound-modal");
      toast(res.xray_warning ? `已保存（提示：${res.xray_warning}）` : "入站已保存并应用");
      await loadInbounds();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  async function deleteInbound(id) {
    if (!confirm("确定删除该入站及所有关联客户端配置？")) return;
    try {
      await request(`/inbounds/${id}`, { method: "DELETE" });
      toast("入站已删除");
      await loadInbounds();
    } catch (e) {
      toast(e.message, "err");
    }
  }

  async function openShareModal(id) {
    try {
      const data = await request(`/inbounds/${id}/links`);
      const list = data.links || [];
      const box = $("#share-list");
      if (!list.length) {
        box.innerHTML = `<p class="muted">此协议暂无可导出的客户端分享链接，请确认已添加并启用设备。</p>`;
      } else {
        box.innerHTML = list.map((item, i) => `
          <div class="qr-card">
            <strong>${escapeHtml(item.remark)}${item.client_name && item.client_name !== "default" ? " · " + escapeHtml(item.client_name) : ""}</strong>
            <canvas id="qr-canvas-${i}"></canvas>
            <div class="qr-uri">${escapeHtml(item.uri)}</div>
            <button type="button" class="btn btn-primary btn-sm btn-full" data-copy-idx="${i}">复制链接</button>
          </div>
        `).join("");
        list.forEach((item, i) => {
          window.XVaultQR.renderToCanvas($(`#qr-canvas-${i}`), item.uri, 210);
        });
        box.querySelectorAll("[data-copy-idx]").forEach((btn) => {
          btn.addEventListener("click", () => copyText(list[Number(btn.dataset.copyIdx)].uri, "分享链接已复制"));
        });
      }
      openModal("share-modal");
    } catch (e) {
      toast(e.message, "err");
    }
  }

  // ---------- Security & Settings ----------
  async function loadSettings() {
    try {
      const s = await request("/settings");
      state.settings = s;
      $("#set-listen").value = s.listen_addr || "127.0.0.1";
      $("#set-port").value = s.port;
      $("#set-basepath").value = s.base_path || "/";
      $("#set-host").value = s.server_host || "";
      $("#set-tls-mode").value = s.tls_mode || "off";
      $("#set-tls-domain").value = s.tls_domain || "";
      $("#set-cert-file").value = s.tls_cert_file || "";
      $("#set-key-file").value = s.tls_key_file || "";
      $("#set-nolog").checked = !!s.privacy_no_log;
      $("#set-sub-enabled").checked = !!s.sub_enabled;
      $("#set-sub-url").textContent = `${window.location.origin}/sub/${s.sub_token}`;
      $("#custom-cert-fields").classList.toggle("hidden", s.tls_mode !== "custom");
      render2FA(s.totp_enabled);
    } catch (e) {
      toast(e.message, "err");
    }
  }

  $("#set-tls-mode").addEventListener("change", () => {
    $("#custom-cert-fields").classList.toggle("hidden", $("#set-tls-mode").value !== "custom");
  });

  $("#settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await request("/settings", {
        method: "PUT",
        body: JSON.stringify({
          listen_addr: $("#set-listen").value,
          port: Number($("#set-port").value),
          base_path: $("#set-basepath").value.trim(),
          server_host: $("#set-host").value.trim(),
          tls_mode: $("#set-tls-mode").value,
          tls_domain: $("#set-tls-domain").value.trim(),
          tls_cert_file: $("#set-cert-file").value.trim(),
          tls_key_file: $("#set-key-file").value.trim(),
          privacy_no_log: $("#set-nolog").checked,
          sub_enabled: $("#set-sub-enabled").checked,
        }),
      });
      toast(res.restart_required ? "已保存，修改监听/端口/证书后请重启 x-vault 服务生效" : "配置已保存");
      await loadSettings();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  $("#btn-rotate-sub").addEventListener("click", async () => {
    if (!confirm("轮换令牌后，旧的订阅地址将立即失效，确定继续？")) return;
    try {
      const res = await request("/settings/rotate-sub", { method: "POST" });
      state.settings.sub_token = res.sub_token;
      $("#set-sub-url").textContent = `${window.location.origin}/sub/${res.sub_token}`;
      toast("订阅令牌已轮换");
    } catch (e) {
      toast(e.message, "err");
    }
  });

  function render2FA(enabled) {
    const box = $("#totp-status-box");
    if (enabled) {
      box.innerHTML = `
        <div class="stack">
          <div><span class="badge badge-ok">2FA 已开启</span></div>
          <label class="field">
            <span>输入当前管理员密码以关闭 2FA</span>
            <input id="totp-disable-pwd" type="password" />
          </label>
          <button type="button" id="btn-disable-2fa" class="btn btn-danger btn-sm">关闭 2FA</button>
        </div>`;
      $("#btn-disable-2fa").addEventListener("click", async () => {
        try {
          await request("/settings/2fa/disable", {
            method: "POST",
            body: JSON.stringify({ password: $("#totp-disable-pwd").value }),
          });
          toast("已关闭 2FA");
          await loadSettings();
        } catch (e) {
          toast(e.message, "err");
        }
      });
    } else {
      box.innerHTML = `
        <div class="stack">
          <div><span class="badge badge-warn">2FA 未开启</span></div>
          <button type="button" id="btn-setup-2fa" class="btn btn-primary btn-sm">生成 2FA 密钥与二维码</button>
          <div id="totp-setup-area" class="stack hidden"></div>
        </div>`;
      $("#btn-setup-2fa").addEventListener("click", async () => {
        const res = await request("/settings/2fa/setup", { method: "POST" });
        const area = $("#totp-setup-area");
        area.classList.remove("hidden");
        area.innerHTML = `
          <div class="qr-card">
            <canvas id="totp-qr-canvas"></canvas>
            <div class="muted tiny">手动密钥：<code class="mono">${escapeHtml(res.secret)}</code></div>
          </div>
          <label class="field">
            <span>扫描后输入 6 位动态验证码完成绑定</span>
            <input id="totp-verify-code" type="text" inputmode="numeric" maxlength="6" placeholder="000000" />
          </label>
          <button type="button" id="btn-enable-2fa" class="btn btn-primary btn-sm">确认启用 2FA</button>`;
        window.XVaultQR.renderToCanvas($("#totp-qr-canvas"), res.uri, 180);
        $("#btn-enable-2fa").addEventListener("click", async () => {
          try {
            await request("/settings/2fa/enable", {
              method: "POST",
              body: JSON.stringify({ code: $("#totp-verify-code").value.trim() }),
            });
            toast("2FA 双因素认证已开启！");
            await loadSettings();
          } catch (e) {
            toast(e.message, "err");
          }
        });
      });
    }
  }

  $("#pwd-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await request("/settings/password", {
        method: "POST",
        body: JSON.stringify({
          new_username: $("#pwd-user").value.trim(),
          current_password: $("#pwd-cur").value,
          new_password: $("#pwd-new").value,
        }),
      });
      toast("密码已修改，请重新登录");
      $("#pwd-cur").value = "";
      $("#pwd-new").value = "";
      await checkAuth();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  // ---------- Xray Config ----------
  async function loadXrayConfig() {
    try {
      const data = await request("/xray/config");
      $("#xray-json-view").textContent = data.config || "{}";
    } catch (e) {
      toast(e.message, "err");
    }
  }

  $("#btn-refresh-cfg").addEventListener("click", loadXrayConfig);
  $("#btn-copy-cfg").addEventListener("click", () => copyText($("#xray-json-view").textContent, "Xray JSON 已复制"));

  checkAuth();
})();
