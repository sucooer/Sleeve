let currentReport = null;
// 手工品番已从 UI 移除（不再提供手动输入框），但分享链接和「品番候选」按钮仍能
// 携带/采用品番：此变量承接 URL 参数与候选按钮写入的值，随请求发给后端。
let manualCatalogValue = "";

// ---------------------------------------------------------------
// 认证（feat/custom-login）：自定义登录页替代浏览器原生 Basic 弹窗。
// 服务端开启 SLEEVE_AUTH 后，/api/* 对未认证请求返回 401（不带
// WWW-Authenticate 头，不会触发系统弹窗）；前端收集凭据、存本地，
// 后续业务请求自动携带 Authorization: Basic。服务端未启用认证时
// /api/health 返回 auth:false，登录层会自动隐藏。
// ---------------------------------------------------------------
const AUTH_STORAGE_KEY = "sleeve_auth_v1";
const AUTH_AT_KEY = "sleeve_auth_at_v1";
const TOKEN_STORAGE_KEY = "sleeve_token_v1";
// 后端没下发 TTL（旧版服务端）时使用的兜底有效期：12 小时，与后端默认一致
const AUTH_TTL_FALLBACK = 12 * 60 * 60;

const getStoredAuth = () => {
  try { return localStorage.getItem(AUTH_STORAGE_KEY) || ""; } catch { return ""; }
};
const setStoredAuth = (value) => {
  try { localStorage.setItem(AUTH_STORAGE_KEY, value); } catch { /* 隐私模式等场景忽略 */ }
};
const clearStoredAuth = () => {
  try { localStorage.removeItem(AUTH_STORAGE_KEY); } catch { /* ignore */ }
};
const getStoredToken = () => { try { return localStorage.getItem(TOKEN_STORAGE_KEY) || ""; } catch { return ""; } };
const setStoredToken = (value) => { try { localStorage.setItem(TOKEN_STORAGE_KEY, value); } catch { /* ignore */ } };
const clearStoredToken = () => { try { localStorage.removeItem(TOKEN_STORAGE_KEY); } catch { /* ignore */ } };
const basicAuthHeader = () => (getStoredToken() ? `Bearer ${getStoredToken()}` : (getStoredAuth() ? `Basic ${getStoredAuth()}` : ""));
const hasStoredCredential = () => Boolean(getStoredToken() || getStoredAuth());

// 认证有效期（秒）。initAuth 从 /api/health 的 auth_ttl 读取；0 = 永不过期。
let authTtl = 0;

// 距离登录是否已超过 TTL：是则清凭据并弹回登录层。
// at=0（旧版本地数据没有时间戳）时不强制过期，等下一次登录写入时间戳。
function checkAuthExpiry() {
  if (!authTtl) return; // 永不过期 / 尚未拿到 TTL
  let at = 0;
  try { at = Number(localStorage.getItem(AUTH_AT_KEY) || 0); } catch { /* ignore */ }
  if (!at) return;
  if (Date.now() - at > authTtl * 1000) expireAuthNow();
}

const expireAuthNow = () => {
  clearStoredAuth(); clearStoredToken();
  try { localStorage.removeItem(AUTH_AT_KEY); } catch { /* ignore */ }
  showLogin("登录已过期，请重新认证");
};

// 统一业务请求入口：自动带上已保存的凭据；收到 401 时清凭据并回到登录层。
async function apiFetch(path, options = {}) {
  checkAuthExpiry();
  const headers = new Headers(options.headers || {});
  const auth = basicAuthHeader();
  if (auth) headers.set("Authorization", auth);
  const response = await fetch(path, { ...options, headers });
  if (response.status === 401) {
    clearStoredAuth(); clearStoredToken();
    showLogin();
    throw new Error("需要登录");
  }
  return response;
}

const showLogin = (message) => {
  const overlay = $("#login-overlay");
  if (overlay) overlay.classList.remove("hidden");
  if (message) {
    const errorEl = $("#login-error");
    if (errorEl) { errorEl.textContent = message; errorEl.hidden = false; }
  }
};
const hideLogin = () => {
  const overlay = $("#login-overlay");
  if (overlay) overlay.classList.add("hidden");
  const errorEl = $("#login-error");
  if (errorEl) errorEl.hidden = true;
};

function setupLoginForm() {
  const form = $("#login-form");
  if (!form) return;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const username = $("#login-username").value.trim();
    const password = $("#login-password").value;
    if (!username || !password) { showLogin("请输入用户名和密码"); return; }
    const submitBtn = $("#login-submit");
    if (submitBtn) submitBtn.disabled = true;
    const credentials = btoa(unescape(encodeURIComponent(`${username}:${password}`)));
    try {
      const response = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Authorization": `Basic ${credentials}` },
        body: JSON.stringify({ username, password }),
      });
      if (response.ok) {
        setStoredAuth(credentials);
        try { localStorage.setItem(AUTH_AT_KEY, String(Date.now())); } catch { /* ignore */ }
        // 登录响应里也带有效期，health 没取到（如已过期的旧登录）时补上
        const data = await response.json().catch(() => ({}));
        if (typeof data.auth_ttl === "number") authTtl = data.auth_ttl;
        hideLogin();
        if ($("#login-password")) $("#login-password").value = "";
      } else {
        showLogin("用户名或密码错误");
      }
    } catch (error) {
      showLogin("无法连接服务器，请稍后重试");
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}

// 启动认证检查：读 /api/health 的 auth 标志，决定登录层去留。
// 服务不可达时保持登录层可见（页面本来就是遮罩，不会闪出内容）。
async function initAuth() {
  setupLoginForm();
  // 登录层默认隐藏：HTML 首屏由 splash 加载动画接管，等 /api/health 确认
  // 后才决定「进页面」还是「换登录层」，刷新不再闪现认证窗口。
  let authEnabled = true;
  try {
    const response = await fetch("/api/health", { cache: "no-store" });
    const data = await response.json().catch(() => ({}));
    authEnabled = data.auth !== false;
    // 后端下发有效期；旧版服务端没有该字段时用兜底 12h
    if (typeof data.auth_ttl === "number") authTtl = data.auth_ttl;
    else if (data.auth) authTtl = AUTH_TTL_FALLBACK;
  } catch (error) { /* 保持默认：视为需要认证 */ }
  if (!authEnabled) { hideLogin(); hideSplash(); return; }
  // 已有凭据但本地没时间戳（旧数据）：记为「刚登录」，从这一刻开始计时
  if (hasStoredCredential()) {
    let at = 0;
    try { at = Number(localStorage.getItem(AUTH_AT_KEY) || 0); } catch { /* ignore */ }
    if (!at) {
      try { localStorage.setItem(AUTH_AT_KEY, String(Date.now())); } catch { /* ignore */ }
    }
  }
  checkAuthExpiry();
  // 到点后即使没有业务请求，也要自动弹回登录层
  setInterval(checkAuthExpiry, 60000);
  if (hasStoredCredential()) {
    // 凭据有效：收掉加载动画进入页面
    hideLogin(); hideSplash();
  } else {
    // 无凭据，或已过期（expireAuthNow 已清凭据并弹过登录层）：换成登录层
    hideSplash(); showLogin();
  }
}

// 加载动画：HTML 默认显示（首屏），initAuth 完成后收起；之后无需再显示。
const hideSplash = () => { const el = $("#splash-screen"); if (el) el.classList.add("hidden"); };

const $ = (selector) => document.querySelector(selector);
const escapeHtml = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[char]));
const display = (value) => value === undefined || value === null || value === "" ? "未确认" : value;

// href 白名单：escapeHtml 只处理字符，不处理协议头 —— href="javascript:..." 里的
// 脚本照样会执行。后端 split_source_urls 已经只放行 http/https，这里再兜一层
// （分享链接、旧报告、上游返回的 URL 都可能带别的东西进来）。
const safeHref = (value) => {
  const text = String(value ?? "").trim();
  return /^https?:\/\//i.test(text) ? text : "#";
};

// 切分粘贴进来的一串链接：换行 / 分号，以及「逗号后面紧跟一个新链接」。
// 原来按 [\n,;]+ 切会把查询参数里带逗号的链接（?ids=1,2）截断；
// 后端 split_source_urls 用的是同一套规则，两边必须一致。
const URL_SPLIT_RE = /[\n;]+|,\s*(?=https?:\/\/)/i;
const splitUrls = (values) => (Array.isArray(values) ? values : [values])
  .flatMap((value) => String(value ?? "").split(URL_SPLIT_RE))
  .map((url) => url.trim())
  .filter(Boolean);

// ---------- 动效支持函数 (#1-019, #2-002) ----------
function updateTabIndicator(activeBtn) {
  if (!activeBtn) return;
  const container = activeBtn.parentElement;
  if (!container) return;
  const indicator = container.querySelector(".tab-indicator");
  if (!indicator) return;
  indicator.style.width = `${activeBtn.offsetWidth}px`;
  indicator.style.transform = `translateX(${activeBtn.offsetLeft}px)`;
  indicator.style.opacity = "1";
}

function triggerStaggerEntrance(container) {
  if (!container) return;
  container.classList.remove("is-revealing");
  void container.offsetWidth;
  const items = container.querySelectorAll(".dossier-hero, .staging-tabs-nav, .field, .note-card, .radar-card, .cover-card, .source, .comparison-row, .card");
  items.forEach((item, idx) => {
    item.style.setProperty("--stagger-idx", String(Math.min(idx, 20)));
  });
  container.classList.add("is-revealing");
}

function flashShimmerSweep(fieldKey) {
  if (!fieldKey) return;
  const targetField = document.querySelector(`.field[data-copy-key="${fieldKey}"]`);
  if (targetField) {
    targetField.classList.remove("shimmer-sweep");
    void targetField.offsetWidth;
    targetField.classList.add("shimmer-sweep");
    setTimeout(() => targetField.classList.remove("shimmer-sweep"), 850);
  }
}

// ---------- MusicBrainz 匹配与查重雷达 ----------
function renderMbRadar(report) {
  const radarBody = $("#mb-radar-content");
  const radarPill = $("#mb-radar-pill");
  const confLevel = $("#confidence-level");
  const confNotes = $("#confidence-notes");
  if (!radarBody) return;

  const duplicates = report.duplicates || [];
  const rgCandidates = report.release_group_candidates || [];
  const rgHit = (report.release || {}).musicbrainz_release_group_mbid || "";

  // 置信度
  const conf = report.confidence || { overall: "medium", notes: [] };
  if (confLevel) {
    const levelMap = { high: "高 (High)", medium: "中 (Medium)", low: "低 (Low)" };
    const classMap = { high: "is-success", medium: "is-warning", low: "is-alert" };
    confLevel.textContent = levelMap[conf.overall] || conf.overall;
    confLevel.className = `pill ${classMap[conf.overall] || ""}`;
  }
  if (confNotes) {
    confNotes.innerHTML = (conf.notes || []).map((n) => `<div class="conf-note-item">· ${escapeHtml(n)}</div>`).join("");
  }

  // 状态 Pill
  if (radarPill) {
    if (duplicates.length) {
      radarPill.textContent = `${duplicates.length} 条已有发行`;
      radarPill.className = "pill is-alert";
    } else if (rgHit || rgCandidates.length) {
      radarPill.textContent = "匹配到已有 RG";
      radarPill.className = "pill is-accent";
    } else {
      radarPill.textContent = "安全 · 查无重复";
      radarPill.className = "pill is-success";
    }
  }

  const blocks = [];

  // 1. 已有 Release 查重告警
  if (duplicates.length) {
    blocks.push(`<div class="radar-card is-dup">
      <div class="radar-card-head">
        <span class="radar-badge is-alert">⚠️ MusicBrainz 已有对应发行 (Release)</span>
        <span class="radar-subtag">请优先复用，避免重复创建</span>
      </div>
      ${duplicates.map((dup) => `
        <div class="radar-dup-item">
          <div class="radar-dup-main">
            <a href="${escapeHtml(safeHref(dup.url))}" target="_blank" class="radar-dup-title"><strong>${escapeHtml(display(dup.title))}</strong> ↗</a>
            <span class="muted">${escapeHtml(display(dup.artist))} · ${escapeHtml(display(dup.date))} · ${escapeHtml(dup.country || "地区未确认")} · ${escapeHtml(dup.track_count || "?")} 轨</span>
          </div>
          <div class="radar-dup-meta">
            <span>MBID: <code>${escapeHtml((dup.release_mbid || "").slice(0, 13))}…</code></span>
            ${dup.barcode ? `<span>条码: <strong>${escapeHtml(dup.barcode)}</strong></span>` : `<span class="muted">条码未录入</span>`}
            <span class="badge-sm">${escapeHtml(dup.match_reason || "匹配")}</span>
          </div>
          <div class="radar-dup-actions">
            ${dup.barcode ? `<button class="btn btn-sm btn-accent use-catalog" data-value="${escapeHtml(dup.barcode)}" type="button">采用此条码 (${escapeHtml(dup.barcode)})</button>` : ""}
            <a href="${escapeHtml(safeHref(dup.url))}" target="_blank" class="btn btn-sm btn-ghost">在 MB 打开编辑 ↗</a>
          </div>
        </div>
      `).join("")}
    </div>`);
  }

  // 2. 匹配到的 Release Group
  if (rgHit) {
    blocks.push(`<div class="radar-card is-rg-hit">
      <div class="radar-card-head">
        <span class="radar-badge is-accent">🎯 已关联已有发行组 (Release Group)</span>
        <span class="radar-subtag">直接复用</span>
      </div>
      <div class="radar-dup-item">
        <a href="https://musicbrainz.org/release-group/${escapeHtml(rgHit)}" target="_blank" class="radar-rg-title"><code>${escapeHtml(rgHit)}</code> ↗</a>
        <p class="muted">本张发行已与该发行组关联，提交时直接挂载，无需新建 Release Group。</p>
      </div>
    </div>`);
  } else if (rgCandidates.length) {
    blocks.push(`<div class="radar-card is-rg-cand">
      <div class="radar-card-head">
        <span class="radar-badge is-accent">🎯 匹配到相近已有发行组 (${rgCandidates.length})</span>
        <span class="radar-subtag">优先复用，避开重复 RG</span>
      </div>
      <div class="radar-rg-list">
        ${rgCandidates.map((rg) => `
          <div class="radar-rg-item">
            <div class="radar-rg-top">
              <span class="radar-rg-title"><strong>${escapeHtml(rg.title)}</strong></span>
              <span class="badge-sm">${escapeHtml(rg.primary_type || "Type")}</span>
              <span class="radar-score">${escapeHtml(rg.score)}% 匹配</span>
            </div>
            <div class="radar-rg-sub muted">${escapeHtml(rg.artist || "")} · ${escapeHtml(rg.release_count)} 个已有发行</div>
            <div class="radar-rg-actions">
              <button class="btn btn-sm btn-accent copy-rg-mbid" data-mbid="${escapeHtml(rg.mbid)}" data-title="${escapeHtml(rg.title)}" type="button">复制 RG MBID (复用)</button>
              <a href="${escapeHtml(safeHref(rg.url))}" target="_blank" class="btn btn-sm btn-ghost">在 MB 查看 ↗</a>
            </div>
          </div>
        `).join("")}
      </div>
    </div>`);
  }

  if (!duplicates.length && !rgHit && !rgCandidates.length) {
    blocks.push(`<div class="clean-state-pill">✓ MusicBrainz 查无同名发行或发行组，可放心新建</div>`);
  }

  radarBody.innerHTML = blocks.join("");
}

// ---------- 冲突决策池渲染 ----------
function renderConflictResolver(report) {
  const container = $("#conflict-resolver");
  if (!container) return;
  const conflicts = (report.source_comparison || []).filter((row) => row.status === "conflict");
  if (!conflicts.length) {
    container.innerHTML = `<div class="clean-state-pill">✓ 各来源核心字段一致，无需仲裁</div>`;
    return;
  }
  container.innerHTML = conflicts.map((row) => `
    <div class="conflict-item-card">
      <div class="conflict-field-title">
        <span>${escapeHtml(row.field)} 差异</span>
        <span>${row.values.length} 来源</span>
      </div>
      <div class="conflict-options-row">
        ${row.values.map((v) => String(v.source || "").startsWith("MusicBrainz") ? `
          <span class="conflict-opt-btn" title="MusicBrainz 仅供参考，不回填报告或填报种子">
            <span>${escapeHtml(v.value)}</span>
            <span class="conflict-opt-source">${escapeHtml(v.source)} · 不可采纳</span>
          </span>
        ` : `
          <button type="button" class="conflict-opt-btn" data-field="${escapeHtml(row.field)}" data-val="${escapeHtml(v.value)}" data-source="${escapeHtml(v.source)}" title="采纳此项作为当前建库值">
            <span>${escapeHtml(v.value)}</span>
            <span class="conflict-opt-source">${escapeHtml(v.source)}</span>
          </button>
        `).join("")}
      </div>
    </div>
  `).join("");
}

// ---------- MusicBrainz POST Seeder 一键填报 ----------
// MB seeding 只认代码不认全称：language=ISO 639-3、script=ISO 15924、
// events.x.country=ISO 3166（全球 XW）。报告里存的是展示用全称
// （English/Latin/Worldwide），直接传会被 MB 判 Invalid 并丢弃。
const MB_LANGUAGE_CODES = {
  english: "eng", japanese: "jpn", korean: "kor", chinese: "zho",
  cantonese: "yue", french: "fra", german: "deu", spanish: "spa",
  portuguese: "por", italian: "ita", russian: "rus", arabic: "ara",
  hindi: "hin", thai: "tha", vietnamese: "vie", indonesian: "ind",
  malay: "msa", dutch: "nld", swedish: "swe", norwegian: "nor",
  danish: "dan", finnish: "fin", polish: "pol", turkish: "tur",
  ukrainian: "ukr", czech: "ces", hungarian: "hun", greek: "ell",
  hebrew: "heb", persian: "fas", urdu: "urd", bengali: "ben",
  tamil: "tam", telugu: "tel", filipino: "fil", tagalog: "tgl",
  "multiple languages": "mul", "no linguistic content": "zxx",
  en: "eng", ja: "jpn", ko: "kor", zh: "zho", fr: "fra", de: "deu",
  es: "spa", pt: "por", it: "ita", ru: "rus", ar: "ara", hi: "hin",
  th: "tha", vi: "vie", id: "ind", ms: "msa", nl: "nld", sv: "swe",
};
const MB_SCRIPT_CODES = {
  latin: "Latn", japanese: "Jpan", han: "Hani",
  "han (simplified)": "Hans", "han (traditional)": "Hant",
  simplified: "Hans", traditional: "Hant", hangul: "Hang",
  cyrillic: "Cyrl", arabic: "Arab", hebrew: "Hebr", greek: "Grek",
  thai: "Thai", devanagari: "Deva", bengali: "Beng", tamil: "Taml",
  telugu: "Telu", malayalam: "Mlym", kannada: "Knda", gujarati: "Gujr",
  gurmukhi: "Guru", hiragana: "Hira", katakana: "Kana",
  armenian: "Armn", georgian: "Geor", ethiopic: "Ethi", lao: "Laoo",
  khmer: "Khmr", myanmar: "Mymr", mongolian: "Mong", tibetan: "Tibt",
  sinhala: "Sinh", oriya: "Orya",
};
const MB_COUNTRY_CODES = {
  worldwide: "XW", "[worldwide]": "XW", global: "XW",
  japan: "JP", china: "CN", taiwan: "TW", "hong kong": "HK",
  "south korea": "KR", korea: "KR", "north korea": "KP",
  "united states": "US", usa: "US", "united kingdom": "GB", uk: "GB",
  france: "FR", germany: "DE", spain: "ES", italy: "IT",
  canada: "CA", australia: "AU", brazil: "BR", mexico: "MX",
  india: "IN", indonesia: "ID", thailand: "TH", vietnam: "VN",
  philippines: "PH", malaysia: "MY", singapore: "SG", russia: "RU",
  netherlands: "NL", sweden: "SE", norway: "NO", denmark: "DK",
  finland: "FI", poland: "PL", turkey: "TR", ukraine: "UA",
  jpn: "JP", chn: "CN", twn: "TW", hkg: "HK", kor: "KR", prk: "KP",
  gbr: "GB", fra: "FR", deu: "DE", esp: "ES", ita: "IT", can: "CA",
  aus: "AU", bra: "BR", mex: "MX", ind: "IN", idn: "ID", tha: "TH",
  vnm: "VN", phl: "PH", mys: "MY", sgp: "SG", rus: "RU", nld: "NL",
  swe: "SE", nor: "NO", dnk: "DK", fin: "FI", pol: "PL", tur: "TR",
  ukr: "UA",
};
function mbSeedCode(value, table, pattern, normalize) {
  const raw = String(value || "").trim();
  if (!raw) return "";
  const mapped = table[raw.toLowerCase()];
  if (mapped) return mapped;
  // 已经是代码形态的原样（规范大小写后）传；查不到映射的全称宁可省略，
  // 也不要传无效值让 MB 整页报错。
  return pattern.test(raw) ? normalize(raw) : "";
}
const mbLanguageCode = (v) => mbSeedCode(v, MB_LANGUAGE_CODES, /^[a-z]{3}$/i, (x) => x.toLowerCase());
const mbScriptCode = (v) => mbSeedCode(v, MB_SCRIPT_CODES, /^[a-z]{4}$/i,
  (x) => x[0].toUpperCase() + x.slice(1).toLowerCase());
const mbCountryCode = (v) => mbSeedCode(v, MB_COUNTRY_CODES, /^[a-z]{2}$/i, (x) => x.toUpperCase());

function seedToMusicBrainz(report) {
  if (!report || !report.release) {
    showToast("请先查询并生成资料后再一键填报", "error");
    return;
  }
  const r = report.release;
  const form = document.createElement("form");
  form.method = "POST";
  form.action = "https://musicbrainz.org/release/add";
  form.target = "_blank";
  form.style.display = "none";

  const addField = (name, val) => {
    if (val === undefined || val === null || val === "" || val === "未确认") return;
    const input = document.createElement("input");
    input.type = "hidden";
    input.name = name;
    input.value = String(val);
    form.appendChild(input);
  };

  addField("name", r.title);
  addField("artist_credit.names.0.name", r.artist);
  if (r.primary_type) addField("type", r.primary_type);
  if (r.status) addField("status", r.status);
  if (r.packaging) addField("packaging", r.packaging);
  addField("language", mbLanguageCode(r.language));
  addField("script", mbScriptCode(r.script));
  if (r.barcode) addField("barcode", r.barcode);
  addField("events.0.country", mbCountryCode(r.country));
  // 种子只用链接查询数据：MB 已有发行组 MBID 只作匹配提示，严禁回填种子。

  if (r.date) {
    const parts = r.date.split("-");
    if (parts[0]) addField("events.0.date.year", parts[0]);
    if (parts[1]) addField("events.0.date.month", parts[1]);
    if (parts[2]) addField("events.0.date.day", parts[2]);
  }

  if (r.label) addField("labels.0.name", r.label);
  if (r.catalog_number) addField("labels.0.catalog_number", r.catalog_number);

  addField("mediums.0.format", r.format || "Digital Media");
  const tracks = report.tracks || [];
  tracks.forEach((track, idx) => {
    addField(`mediums.0.track.${idx}.name`, track.title);
    if (track.length) addField(`mediums.0.track.${idx}.length`, track.length);
    if (track.artist && track.artist !== r.artist) {
      addField(`mediums.0.track.${idx}.artist_credit.names.0.name`, track.artist);
    }
  });

  const urls = (report.external_links || []).filter((item) => !String(item.source || "").startsWith("MusicBrainz"));
  urls.forEach((item, idx) => {
    addField(`urls.${idx}.url`, item.url);
  });

  const editNote = (report.edit_notes || {}).combined || "";
  if (editNote) addField("edit_note", editNote);

  document.body.appendChild(form);
  form.submit();
  setTimeout(() => form.remove(), 1000);
  showToast("已打开 MusicBrainz 并通过 POST 自动预填整张发行！");
}

// ---------- MB 步骤 Tab 导航 (#1-019) ----------
let stageTabsInitialized = false;
function initStageTabs() {
  const tabsNav = document.querySelector(".staging-tabs-nav");
  if (!tabsNav) return;
  const indicator = tabsNav.querySelector(".stage-indicator");

  function updateIndicator(btn) {
    if (!btn || !indicator) return;
    indicator.style.width = `${btn.offsetWidth}px`;
    indicator.style.transform = `translateX(${btn.offsetLeft - 6}px)`;
    indicator.style.opacity = "1";
  }

  if (!stageTabsInitialized) {
    stageTabsInitialized = true;
    tabsNav.addEventListener("click", (e) => {
      const tabBtn = e.target.closest(".stage-tab");
      if (!tabBtn) return;
      const stage = tabBtn.dataset.stage;
      tabsNav.querySelectorAll(".stage-tab").forEach((b) => b.classList.toggle("active", b === tabBtn));
      updateIndicator(tabBtn);

      const panes = {
        info: $("#stage-pane-info"),
        tracks: $("#stage-pane-tracks"),
        links: $("#stage-pane-links"),
        audit: $("#stage-pane-audit")
      };
      Object.entries(panes).forEach(([key, pane]) => {
        if (pane) {
          const isCurrent = key === stage;
          pane.classList.toggle("hidden", !isCurrent);
          if (isCurrent) {
            pane.style.animation = "none";
            void pane.offsetWidth;
            pane.style.animation = "";
          }
        }
      });
    });
  }

  const activeBtn = tabsNav.querySelector(".stage-tab.active");
  if (activeBtn) setTimeout(() => updateIndicator(activeBtn), 50);
}

// ---------- 伴侣分屏模式 ----------
function toggleCompanionMode() {
  const isCompanion = document.body.classList.toggle("companion-mode");
  showToast(isCompanion ? "已开启分屏伴侣模式 (380px 停靠)" : "已恢复完整工作台三栏模式");
}

// ---------- 命令面板 (Cmd+K) ----------
function executeCommand(action) {
  if (!action) return;
  switch (action) {
    case "mb-seed":
      seedToMusicBrainz(currentReport);
      break;
    case "copy-tracklist":
      if (currentReport) copyText(trackParserText(currentReport), null, "Track Parser 纯文本");
      else showToast("当前未生成任何资料", "error");
      break;
    case "copy-tracklist-artist":
      if (currentReport) copyText(trackParserText(currentReport, true), null, "Track Parser（带艺人）");
      else showToast("当前未生成任何资料", "error");
      break;
    case "copy-editnote":
      if (currentReport) copyText(((currentReport.edit_notes || {}).combined || ""), null, "Edit Note 草稿");
      else showToast("当前未生成任何资料", "error");
      break;
    case "copy-markdown":
      if (currentReport) copyText(reportMarkdown(currentReport), null, "Markdown 完整报告");
      else showToast("当前未生成任何资料", "error");
      break;
    case "toggle-companion":
      toggleCompanionMode();
      break;
    case "fill-sample":
      $("#btn-sample-urls")?.click();
      break;
    default:
      break;
  }
}

function initCmdPalette() {
  const palette = $("#cmd-palette");
  const input = $("#cmd-input");
  const list = $("#cmd-list");
  if (!palette || !input || !list) return;

  const openPalette = () => {
    palette.classList.remove("hidden");
    input.value = "";
    filterItems("");
    input.focus();
  };

  const closePalette = () => {
    palette.classList.add("hidden");
  };

  const filterItems = (query) => {
    const q = query.trim().toLowerCase();
    const items = list.querySelectorAll(".cmd-item");
    items.forEach((item) => {
      const text = item.textContent.toLowerCase();
      item.classList.toggle("hidden", q && !text.includes(q));
    });
  };

  input.addEventListener("input", () => filterItems(input.value));
  $("#btn-open-cmd")?.addEventListener("click", openPalette);

  palette.addEventListener("click", (e) => {
    if (e.target === palette) closePalette();
  });

  window.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (palette.classList.contains("hidden")) openPalette();
      else closePalette();
    }
    if (e.key === "Escape" && !palette.classList.contains("hidden")) {
      closePalette();
    }
    if (e.altKey && e.key.toLowerCase() === "c") {
      e.preventDefault();
      toggleCompanionMode();
    }
  });

  list.addEventListener("click", (e) => {
    const item = e.target.closest(".cmd-item");
    if (!item) return;
    executeCommand(item.dataset.action);
    closePalette();
  });
}

function renderEditNotes(editNotes, filterCover = false) {
  const metaMap = {
    release: {
      badge: "Release 草稿",
      badgeClass: "badge-release",
      title: "Release 发行提交说明",
      sub: "用于在 MusicBrainz 添加或编辑 Release 时，填入步骤底部的 Edit Note 框（含来源清单）",
      btnLabel: "复制 Release 说明",
      btnToast: "Release 提交说明",
      icon: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><circle cx="12" cy="12" r="3"></circle></svg>`,
    },
    cover: {
      badge: "Cover 草稿",
      badgeClass: "badge-cover",
      title: "Cover 封面上传说明",
      sub: "用于在 MusicBrainz 上传或补充封面图时，填入 Edit Note 框（含原图直链）",
      btnLabel: "复制 Cover 说明",
      btnToast: "Cover 提交说明",
      icon: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"></rect><circle cx="8.5" cy="8.5" r="1.5"></circle><polyline points="21 15 16 10 5 21"></polyline></svg>`,
    },
    work: {
      badge: "Work 关系草稿",
      badgeClass: "badge-work",
      title: "Work / 录音关系提交说明",
      sub: "用于在 MusicBrainz 关联 Work、作词/作曲和制作人员时，填入 Edit Note 框（含逐轨 recording 对应状态）",
      btnLabel: "复制 Work 关系说明",
      btnToast: "Work 关系提交说明",
      icon: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 18V5l12-2v13"></path><circle cx="6" cy="18" r="3"></circle><circle cx="18" cy="16" r="3"></circle></svg>`,
    },
    recording: {
      badge: "Recording 草稿",
      badgeClass: "badge-recording",
      title: "Recording 录音提交说明",
      sub: "用于单曲或独立录音条目提交说明",
      btnLabel: "复制 Recording 说明",
      btnToast: "Recording 提交说明",
      icon: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"></polygon><path d="M19.07 4.93a10 10 0 0 1 0 14.14M15.54 8.46a5 5 0 0 1 0 7.07"></path></svg>`,
    },
  };

  const orderMap = { release: 1, cover: 2, work: 3, recording: 4 };
  const entries = Object.entries(editNotes || {})
    .filter(([name]) => !filterCover || name !== "cover")
    .sort((a, b) => (orderMap[a[0].toLowerCase()] || 99) - (orderMap[b[0].toLowerCase()] || 99));

  if (!entries.length) {
    return `<div class="empty">暂无 Edit Note 草稿。</div>`;
  }

  return entries.map(([name, note]) => {
    const key = name.toLowerCase();
    const meta = metaMap[key] || {
      badge: `${name.toUpperCase()} 草稿`,
      badgeClass: "badge-default",
      title: `${name.toUpperCase()} 提交说明`,
      sub: "用于对应环节的 Edit Note 框",
      btnLabel: `复制 ${name} 说明`,
      btnToast: `${name} 提交说明`,
      icon: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline></svg>`,
    };

    return `
      <div class="note-card note-card-${escapeHtml(key)}">
        <div class="note-card-head">
          <div class="note-card-left">
            <span class="note-card-badge ${meta.badgeClass}">${meta.icon}<span>${escapeHtml(meta.badge)}</span></span>
            <div class="note-card-info">
              <h4 class="note-card-title">${escapeHtml(meta.title)}</h4>
              <p class="note-card-sub">${escapeHtml(meta.sub)}</p>
            </div>
          </div>
          <button class="btn btn-sm btn-copy-note copy-note" data-note="${escapeHtml(note)}" data-label="${escapeHtml(meta.btnToast)}" type="button" title="点击复制整段说明到剪贴板">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
              <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
            </svg>
            <span>${escapeHtml(meta.btnLabel)}</span>
          </button>
        </div>
        <div class="note-card-body">
          <pre class="note-card-pre">${escapeHtml(note)}</pre>
        </div>
      </div>
    `;
  }).join("");
}

function renderReport(report) {
  // 单曲链接的报告结构与专辑报告几乎不重叠，走独立渲染
  if (report.report_type === "song") {
    currentReport = report;
    renderSongReport(report);
    return;
  }
  currentReport = report;
  // #results 与 #song-results 是同级区块：上一次查询可能是单曲报告，切回专辑报告时
  // 必须显式收起它，否则两份报告会同时挂在页面上。
  $("#staging-empty")?.classList.add("hidden");
  $("#song-results").classList.add("hidden");
  $("#results").classList.remove("hidden");
  document.body.classList.add("has-results");
  const confTextMap = {
    high: "高置信度 (High)",
    medium: "中置信度 (Medium)",
    low: "需人工核对 (Low)"
  };
  const confLabel = confTextMap[(report.confidence || {}).overall] || (report.confidence || {}).overall || "置信度评估中";
  $("#report-title").textContent = report.release.title || "建库资料";
  $("#report-subtitle").textContent = `${report.release.artist || "未知艺人"} · ${report.release.date || "日期待确认"} · ${confLabel}`;

  const mbAddBtn = $("#open-mb-add");
  if (mbAddBtn) {
    const p = new URLSearchParams();
    if (report.release.title) p.set("name", report.release.title);
    if (report.release.artist) p.set("artist_credit.names.0.name", report.release.artist);
    mbAddBtn.href = `https://musicbrainz.org/release/add?${p.toString()}`;
  }

  const fields = [
    ["Title", report.release.title], ["Artist", report.release.artist], ["Release group", report.release.release_group],
    ["Primary type", report.release.primary_type], ["Secondary types", (report.release.secondary_types || []).join(", ")],
    ["Status", report.release.status ? `${report.release.status}（${report.release.status_source || ""}）` : `未推导（${report.release.status_source || "请人工选择"}）`], ["Language", report.release.language], ["Script", report.release.script],
    ["Date", report.release.date], ["Country", report.release.country], ["Label / imprint", report.release.label],
    ["Catalog number", report.release.catalog_number], ["Barcode", report.release.barcode || report.release.barcode_status],
    ["Packaging", report.release.packaging], ["Format", report.release.format], ["Release MBID", report.release.musicbrainz_release_mbid]
  ];
  const missing = report.missing_fields || [];
  $("#missing-fields").innerHTML = missing.length ? `<div class="missing-banner"><div class="missing-banner-title"><span>⚠️ 还需人工补齐 ${missing.length} 项</span></div><div class="missing-list">${missing.map((item) => `<div class="missing-item"><span class="missing-name">${escapeHtml(item.field)}</span><span class="missing-desc">${escapeHtml(item.hint)}</span></div>`).join("")}</div></div>` : "";

  const warnFields = new Set();
  if (!report.release.barcode) warnFields.add("Barcode");
  if (!report.release.catalog_number) warnFields.add("Catalog number");
  $("#release-fields").innerHTML = fields.map(([key, value]) => {
    const disp = display(value);
    const isUnconfirmed = disp === "未确认";
    const copyable = !isUnconfirmed;
    return `<div class="field ${warnFields.has(key) ? "warn" : ""} ${copyable ? "copyable" : "unconfirmed"}" ${copyable ? `data-copy-key="${escapeHtml(key)}" data-copy-val="${escapeHtml(value)}" title="点击复制 ${escapeHtml(key)}"` : ""}>
      <div class="key"><span>${escapeHtml(key)}</span>${copyable ? `<span class="field-copy-hint">复制</span>` : ""}</div>
      <div class="value ${isUnconfirmed ? "val-unconfirmed" : ""}">${escapeHtml(disp)}</div>
    </div>`;
  }).join("");

  const cover = report.release.cover_art_url;
  $("#cover-panel").innerHTML = `${cover ? `<img src="${escapeHtml(safeHref(cover))}" alt="${escapeHtml(report.release.title)} cover" />` : `<div class="cover-placeholder">未找到可靠封面<br/>请从发行平台取原图</div>`}<div class="cover-meta"><strong>推荐封面来源</strong><p>${cover ? `<a href="${escapeHtml(safeHref(cover))}" target="_blank" rel="noreferrer">打开原图</a>` : "待人工补充"}</p><p class="muted">保持原图，不裁剪、不 AI 放大、不加水印。</p></div>`;
  $("#sources").innerHTML = report.sources.length ? report.sources.map((source) => `<div class="source"><div class="source-name">${escapeHtml(source.name)} <span class="muted">${escapeHtml(source.status || "")}</span></div><a href="${escapeHtml(safeHref(source.url))}" target="_blank" rel="noreferrer">${escapeHtml(source.url || "无链接")}</a></div>`).join("") : `<div class="empty">没有成功的来源。</div>`;

  const coverSources = report.release.cover_sources || [];
  $("#cover-sources").innerHTML = coverSources.length ? `
    <div class="cover-card">
      <div class="cover-card-header">
        <span class="cover-card-badge">🖼️ 封面原图</span>
        <span class="cover-card-hint">最大尺寸 · 无需裁剪</span>
      </div>
      <div class="cover-card-list">
        ${coverSources.map((item) => {
          const resMatch = (item.note || "").match(/\d+\s*[×xX*]\s*\d+/);
          const resLabel = resMatch ? resMatch[0] : (item.note || "原图");
          return `
          <a class="cover-item" href="${escapeHtml(safeHref(item.url))}" target="_blank" rel="noreferrer" title="打开 ${escapeHtml(item.site)} 原图 (${escapeHtml(item.note || "")})">
            <div class="cover-item-left">
              <span class="cover-site-name">${escapeHtml(item.site)}</span>
              <span class="cover-res-badge">${escapeHtml(resLabel)}</span>
            </div>
            <span class="cover-external-icon">↗</span>
          </a>`;
        }).join("")}
      </div>
      ${report.release.cover_upload_url ? `
        <div class="cover-upload-row">
          <a class="cover-upload-btn" href="${escapeHtml(safeHref(report.release.cover_upload_url))}" target="_blank" rel="noreferrer" title="跳转至 MusicBrainz 该 Release 的封面上传页">
            <span>⚡ 给已存在的 Release 补图</span>
            <span>→</span>
          </a>
        </div>
      ` : ""}
    </div>
  ` : "";

  // 封面 Edit note 草稿：原本挂在 11「Edit note 草稿」里，和封面/来源隔了半页；
  // 搬进本卡、紧贴来源列表，写封面说明时不用来回滚。
  const coverNote = (report.edit_notes || {}).cover || "";
  $("#cover-note").innerHTML = coverNote ? renderEditNotes({ cover: coverNote }, false) : "";

  $("#source-comparison").innerHTML = (report.source_comparison || []).map((row) => `<div class="comparison-row ${escapeHtml(row.status)}"><div class="comparison-field">${escapeHtml(row.field)}</div><div class="comparison-status ${escapeHtml(row.status)}">${row.status === "match" ? "一致" : row.status === "conflict" ? "冲突" : "缺失"}</div><div class="comparison-values">${row.values.length ? row.values.map((item) => `<div><span>${escapeHtml(item.source)}：</span><strong>${escapeHtml(display(item.value))}</strong></div>`).join("") : `<span>${escapeHtml(row.note)}</span>`}</div></div>`).join("") || `<div class="empty">没有足够的来源用于对比。</div>`;

  const externalLinks = report.external_links || [];
  $("#external-count").textContent = `${externalLinks.length} 条`;
  const platformSearch = report.external_platform_search || [];
  const tableHtml = externalLinks.length ? `
    <div class="table-wrap">
      <table class="external-table">
        <thead>
          <tr>
            <th>站点</th>
            <th>MusicBrainz 关系类型</th>
            <th>链接</th>
            <th>来源</th>
          </tr>
        </thead>
        <tbody>
          ${externalLinks.map((item) => `
            <tr>
              <td><strong>${escapeHtml(item.site)}</strong></td>
              <td><code>${escapeHtml(item.relationship)}</code></td>
              <td><a href="${escapeHtml(safeHref(item.url))}" target="_blank" rel="noreferrer">${escapeHtml(item.url)}</a></td>
              <td class="muted">${escapeHtml(item.source)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
    <p class="muted font-xs">关系类型照抄；标注「自动发现」的链接是按条码或标题检索到的候选，添加前请核对。</p>
  ` : `<div class="empty">还没有可用的外部链接。</div>`;

  const searchBoxHtml = platformSearch.length ? `
    <div class="sub-helper-card">
      <div class="helper-card-head">
        <span class="helper-badge">🔍 平台外链补充</span>
        <span class="muted font-xs">点击打开搜索页，找到后把 URL 贴回输入框即可自动归类</span>
      </div>
      <div class="lookup-actions">
        ${platformSearch.map((item) => `
          <a class="lookup-link" href="${escapeHtml(safeHref(item.url))}" target="_blank" rel="noreferrer">
            <span>${escapeHtml(item.name)} 搜索</span>
            <span class="link-arrow">↗</span>
          </a>
        `).join("")}
      </div>
      ${report.external_platform_search_note ? `<p class="muted font-xs helper-note">${escapeHtml(report.external_platform_search_note)}</p>` : ""}
    </div>
  ` : "";

  $("#external-links").innerHTML = tableHtml + searchBoxHtml;

  const candidates = report.catalog_candidates || [];
  // 手工品番是模块级状态，会跟着之后的每一次查询（后端拿非空的手工值覆盖自动抓到的品番）。
  // 没有清除入口的话，点过一次「品番候选」就再也回不到自动结果了：这里显示当前生效的值，
  // 并给出清除按钮。
  const catalogBlocks = [];
  if (manualCatalogValue) {
    catalogBlocks.push(`<div class="manual-catalog">
      <div class="manual-catalog-header">
        <span class="manual-catalog-title">手工品番：<code>${escapeHtml(manualCatalogValue)}</code></span>
        <button class="clear-catalog" type="button" title="清除手工品番，恢复为自动抓取">清除</button>
      </div>
      <span class="manual-catalog-desc">覆盖了自动抓到的品番，后续查询也会生效</span>
    </div>`);
  }
  if (candidates.length) {
    catalogBlocks.push(`<div class="lookup-hint">品番候选（点击采用为手工品番）：</div><div class="lookup-actions">${candidates.map((item) => `<button class="lookup-link use-catalog" data-value="${escapeHtml(item.value)}">${escapeHtml(item.value)}（${escapeHtml(item.source)}）</button>`).join("")}</div><div class="lookup-hint">${escapeHtml(candidates[0].note)}</div>`);
  }
  $("#catalog-candidates").innerHTML = catalogBlocks.join("");

  const links = report.lookup_links || [];
  $("#lookup-links").innerHTML = links.length ? `
    <div class="sub-helper-card lookup-guide-card">
      <div class="helper-card-head">
        <span class="helper-badge">📦 品番外部核验渠道</span>
        <span class="muted font-xs">若商店返回 403，改用 Google 站内搜索；找到后把链接贴回输入框即可自动取品番</span>
      </div>
      <div class="lookup-actions">
        ${links.map((item) => `
          <a class="lookup-link" href="${escapeHtml(safeHref(item.url))}" target="_blank" rel="noreferrer" title="${escapeHtml(item.url)}">
            <span>${escapeHtml(item.name)}</span>
            <span class="link-arrow">↗</span>
          </a>
        `).join("")}
      </div>
    </div>
  ` : "";

  // 查重：MusicBrainz 查重告警已移至右栏 MB RADAR 统一高亮展示
  // 此处保留 duplicates DOM 节点仅供测试与兼容性读取，左侧卡片保持 hidden
  const duplicates = report.duplicates || [];
  $("#duplicates-card")?.classList.add("hidden");
  $("#duplicates").innerHTML = duplicates.length ? duplicates.map((item) => `<div class="duplicate"><div class="duplicate-head"><a href="${escapeHtml(safeHref(item.url))}" target="_blank" rel="noreferrer"><strong>${escapeHtml(display(item.title))}</strong></a> <span class="muted">${escapeHtml(display(item.artist))} · ${escapeHtml(display(item.date))} · ${escapeHtml(item.country || "地区未确认")} · ${escapeHtml(item.track_count || "?")} 轨</span></div><div class="duplicate-body"><div><span class="muted">那张已挂：</span>${(item.linked_sites || []).length ? escapeHtml(item.linked_sites.join("、")) : "没有任何平台链接"}</div><div><span class="muted">本张还缺：</span>${(item.missing_sites || []).length ? escapeHtml(item.missing_sites.join("、")) : "无，链接已齐"}</div></div></div>`).join("") : "";

  // 发行地区：给出 [None] / [Worldwide] / 全部国家 三种可复制形态
  const events = report.release_events || {};
  const eventCountries = events.countries || [];
  const eventCodes = eventCountries.map((item) => item.code).filter(Boolean);
  $("#event-count").textContent = eventCodes.length ? `${eventCodes.length} 个地区` : "未确认";
  $("#release-events").innerHTML = `<div class="event-head"><span class="pill">${escapeHtml(events.mode || "unknown")}</span><span class="muted">日期 ${escapeHtml(display(events.date))} · 来源 ${escapeHtml(events.source || "未确认")}</span></div><p class="muted">${escapeHtml(events.note || "")}</p>` + (eventCodes.length ? `<div class="event-codes">${eventCountries.map((item) => `<span class="event-code" title="${escapeHtml(item.date || "")}">${escapeHtml(item.code)}${item.name ? ` <span class="muted">${escapeHtml(item.name)}</span>` : ""}</span>`).join("")}</div><div class="lookup-actions"><span class="muted">也可以整个留空（[None]）：</span><button class="secondary copy-events${events.mode === "countries" ? "" : " btn-sm"}" data-events="${escapeHtml(events.mode === "countries" ? eventCodes.join(", ") : "XW")}" type="button">复制 ${events.mode === "countries" ? "全部国家" : "[Worldwide]"}</button>${events.mode === "countries" ? `<button class="secondary copy-events btn-sm" data-events="XW" type="button">复制 [Worldwide]</button>` : ""}</div>` : `<div class="empty">没有查到发行地区，请人工补齐。</div>`);

  // Annotation 草稿：版权行 + 可用地区
  const annotation = report.annotation || {};
  $("#annotation").innerHTML = annotation.combined ? `<div class="note-block"><div class="note-head"><span>Copyright notice</span></div><pre>${escapeHtml(annotation.copyright || "（没有查到版权行）")}</pre></div><div class="note-block"><div class="note-head"><span>Countries where available</span></div><pre>${escapeHtml(annotation.available || "（没有查到可用地区）")}</pre></div><p class="muted">复制你确认过的版权行与地区。</p>` : `<div class="empty">没有拿到可用的版权行或地区信息，没有生成 Annotation 草稿。</div>`;

  // 艺人解析：别建重名艺人
  const artistCredits = report.artist_credits || [];
  const rgCandidates = report.release_group_candidates || [];
  const rgNote = report.release.musicbrainz_release_group_mbid ? `<div class="rg-hit"><span class="rg-hit-mark">✅</span><span>MusicBrainz 已经匹配到发行组 <a href="https://musicbrainz.org/release-group/${escapeHtml(report.release.musicbrainz_release_group_mbid)}" target="_blank" rel="noreferrer"><code>${escapeHtml(report.release.musicbrainz_release_group_mbid)}</code></a>，直接用它，<strong>不要新建</strong>。</span></div>` : "";
  $("#artist-credits").innerHTML = `<div class="table-wrap"><table><thead><tr><th>名称</th><th>MusicBrainz 艺人 MBID</th><th>范围</th><th>来源</th></tr></thead><tbody>${artistCredits.map((item) => `<tr><td><strong>${escapeHtml(item.name)}</strong></td><td>${item.mbid ? `<a href="https://musicbrainz.org/artist/${escapeHtml(item.mbid)}" target="_blank" rel="noreferrer"><code>${escapeHtml(item.mbid)}</code></a>` : `<span class="empty">未确认，先在 MusicBrainz 搜同名艺人</span>`}</td><td>${item.scope === "release" ? "发行" : `曲目 ${escapeHtml(item.track || "")}`}</td><td class="muted">${escapeHtml(item.source || "")}${(item.candidates || []).length > 1 ? `（另有 ${item.candidates.length - 1} 个同名候选，打开 MBID 页核对消歧义注释）` : ""}</td></tr>`).join("")}</tbody></table></div><p class="muted">Add release 时把上面的 MBID 填进 Artist Credit，避免新建一个重名艺人；多艺人 / feat. 也要逐条确认。</p>`;
  $("#release-groups").innerHTML = rgNote + (rgCandidates.length ? `<div class="lookup-hint">MusicBrainz 里已有的相近发行组（点按钮复制 MBID，填进 Add release 的 Release group）：</div><div class="lookup-actions">${rgCandidates.map((item) => `<button class="lookup-link copy-mbid" data-mbid="${escapeHtml(item.mbid)}" data-label="${escapeHtml(item.title)}（${escapeHtml(item.primary_type || "类型未确认")}，${escapeHtml(item.artist || "")}，${escapeHtml(item.release_count)} 个发行）">${escapeHtml(item.title)} · ${escapeHtml(item.primary_type || "?")} · ${escapeHtml(item.artist || "")} · ${escapeHtml(item.release_count)} 发行</button><a class="lookup-link" href="${escapeHtml(safeHref(item.url))}" target="_blank" rel="noreferrer" title="${escapeHtml(item.url)}">↗</a>`).join("")}</div><p class="muted">如果其中一条就是这张专辑的发行组，复用它而不是新建；都不匹配才新建，并顺手补上类型与消歧义注释。</p>` : (rgNote ? "" : `<div class="empty">没有找到相近的已有发行组，这一张大概率需要新建 Release group（注意类型选对，合辑勾 Compilation）。</div>`));

  const tracks = report.tracks || [];
  const multiDisc = hasMultipleDiscs(tracks);
  const isrcCount = tracks.filter((track) => track.isrc).length;
  $("#track-count").textContent = tracks.length ? `${tracks.length} tracks · ISRC ${isrcCount}/${tracks.length}` : "0 tracks";
  $("#tracklist-parser").textContent = trackParserText(report);
  const parserArtist = $("#tracklist-parser-artist");
  if (parserArtist) parserArtist.textContent = trackParserText(report, true);
  $("#tracks").innerHTML = tracks.length ? tracks.map((track, index) => `<tr><td>${escapeHtml(trackNumberLabel(track, index, multiDisc))}</td><td><strong>${escapeHtml(track.title)}</strong></td><td>${escapeHtml(track.artist || "跟随发行艺人")}</td><td>${escapeHtml(track.length || "未确认")}</td><td>${track.isrc ? `<code class="copyable-code" data-copy="${escapeHtml(track.isrc)}" title="点击复制 ISRC">${escapeHtml(track.isrc)}</code>` : `<span class="empty">未确认</span>`}</td><td>${track.recording_mbid ? `<a href="https://musicbrainz.org/recording/${escapeHtml(track.recording_mbid)}" target="_blank" rel="noreferrer">${escapeHtml(track.recording_mbid.slice(0, 8))}…</a>` : `<span class="empty">新建 / 待确认</span>`}</td></tr>`).join("") : `<tr><td colspan="6" class="empty">没有找到曲目表，请提供更具体的发行链接。</td></tr>`;

  renderChecklist("checklist", report.manual_review || [], checklistKey(report));
  $("#edit-notes").innerHTML = renderEditNotes(report.edit_notes || {});
  const workRels = report.work_relations || { status: "skipped", notice: "", items: [], work_count: 0, relation_count: 0 };
  const wrCount = $("#work-relations-count");
  if (wrCount) {
    const creditsN = (workRels.apple_credits || []).length;
    wrCount.textContent = creditsN ? `Apple Credits ${creditsN} 曲` : (workRels.status === "skipped" ? "未查询" : `${workRels.work_count || 0} work / ${workRels.relation_count || 0} 关系`);
  }
  $("#work-relations").innerHTML = renderWorkRelations(workRels);
  // 11b「Work 关系与 Credits」是曲目级信息（Apple 歌曲页 Credits + 逐轨 work 关系），
  // 输入链接是专辑链接（整张发行）时不显示：整张的 work 关系与 11「Edit note 草稿」
  // 里的 work 草稿重复，且专辑页本身也抓不到 Apple Credits。
  const m11b = $("#m11b");
  if (m11b) m11b.classList.add("hidden");
  const lyricsCandidates = report.lyrics_candidates || [];
  $("#lyrics-candidates").innerHTML = lyricsCandidates.length ? renderLyricsCandidates(lyricsCandidates) : "";
  const linkify = (text) => escapeHtml(text).replace(/(https?:\/\/[^\s，。、<]+)/g, '<a href="$1" target="_blank" rel="noreferrer">$1</a>');
  const diagItems = [];
  (report.source_errors || []).forEach((item) => {
    diagItems.push(`<div class="diag-item is-error">
      <span class="diag-tag error">${escapeHtml(item.source || "错误")}</span>
      <div class="diag-content">${linkify(item.error)}</div>
    </div>`);
  });
  (report.source_warnings || []).forEach((item) => {
    diagItems.push(`<div class="diag-item is-warning">
      <span class="diag-tag warning">${escapeHtml(item.source || "提示")}</span>
      <div class="diag-content">${linkify(item.warning)}</div>
    </div>`);
  });
  (report.confidence.notes || []).forEach((note) => {
    diagItems.push(`<div class="diag-item is-info">
      <span class="diag-tag info">核验</span>
      <div class="diag-content">${linkify(note)}</div>
    </div>`);
  });
  (report.api_notes || []).forEach((note) => {
    diagItems.push(`<div class="diag-item is-system">
      <span class="diag-tag system">系统</span>
      <div class="diag-content">${linkify(note)}</div>
    </div>`);
  });
  $("#diagnostics").innerHTML = diagItems.join("") || `<div class="empty">无诊断日志。</div>`;
  // 待勾计数与进度条由 renderChecklist → syncChecklistProgress 统一维护
  // （原来这里直接写死 `${manual_review.length} 项待勾`，勾选后永远不变）
  // 完成度分母由**实际渲染的字段**推导（发行字段 + 来源对比字段），不再写死 21：
  // 后端加字段时写死的分母会静默失真，进度条永远是错的
  renderRail(report, fields.length + (report.source_comparison || []).length);
  renderConflictResolver(report);
  renderMbRadar(report);
  initStageTabs();
  const resultsBox = $("#results");
  triggerStaggerEntrance(resultsBox);
  const activeTab = document.querySelector(".tracklist-tabs .tab-btn.active");
  if (activeTab) updateTabIndicator(activeTab);
}

function renderSongReport(report) {
  const s = report.song || {};
  $("#staging-empty")?.classList.add("hidden");
  $("#results").classList.add("hidden");
  const box = $("#song-results");
  box.classList.remove("hidden");
  document.body.classList.add("has-results");
  triggerStaggerEntrance(box);
  $("#song-report-title").textContent = s.title || "单曲资料";
  const albumPart = s.album ? `《${s.album}》` : "所属专辑未确认";
  $("#song-report-subtitle").textContent = `${s.artist || "未知艺人"} · ${albumPart}${s.release_date ? ` · ${s.release_date}` : ""}`;

  // S1 歌曲信息
  const cover = s.artwork_url;
  $("#song-cover").innerHTML = cover
    ? `<img src="${escapeHtml(safeHref(cover))}" alt="${escapeHtml(s.title || "cover")}" />`
    : `<div class="cover-placeholder">未找到该单曲封面</div>`;
  const fields = [
    ["Artist", s.artist],
    ["时长", s.length || "未确认"],
    ["ISRC", s.isrc || "未确认"],
    ["ISWC", s.iswc || "未确认"],
    ["发行日期", s.release_date || "未确认"],
    ["类型", s.genre || "未确认"],
  ];
  $("#song-fields").innerHTML = fields.map(([key, value]) => {
    const disp = display(value);
    const isUnconfirmed = disp === "未确认";
    const copyable = !isUnconfirmed;
    return `<div class="field ${copyable ? "copyable" : "unconfirmed"}" ${copyable ? `data-copy-key="${escapeHtml(key)}" data-copy-val="${escapeHtml(value)}" title="点击复制 ${escapeHtml(key)}"` : ""}>
      <div class="key"><span>${escapeHtml(key)}</span>${copyable ? `<span class="field-copy-hint">复制</span>` : ""}</div>
      <div class="value ${isUnconfirmed ? "val-unconfirmed" : ""}">${escapeHtml(disp)}</div>
    </div>`;
  }).join("");

  // S2 所属专辑：给线索 + 一键切专辑报告
  const albumUrl = s.album_url || "";
  $("#song-album-card").innerHTML = `<div class="song-album">
    <div>
      <strong>${escapeHtml(s.album || "未确认")}</strong>
      <p class="muted">${escapeHtml(s.album_source || "平台")} ID ${escapeHtml(s.album_platform_id || "—")}${s.track_url ? `<br/><a href="${escapeHtml(safeHref(s.track_url))}" target="_blank" rel="noreferrer">打开 ${escapeHtml(s.album_source || "平台")} 单曲页</a>` : ""}</p>
    </div>
    <div class="lookup-actions">
      ${albumUrl ? `<button class="lookup-link song-to-album" data-url="${escapeHtml(albumUrl)}" type="button">用专辑方式查询</button><a class="lookup-link" href="${escapeHtml(safeHref(albumUrl))}" target="_blank" rel="noreferrer">打开专辑页</a>` : ""}
    </div>
  </div>
  ${albumUrl ? `<p class="hint">单曲报告聚焦 recording / work / credits / 歌词页；要建整张专辑（条码、品番、发行地区、全部曲目）时用「用专辑方式查询」。</p>` : `<p class="hint">${escapeHtml(s.album_source || "该平台")} 未返回所属专辑的 ID / 链接；需要专辑资料时请粘贴专辑链接再查询。</p>`}`;

  // S3 Apple Credits
  $("#song-credits").innerHTML = renderSongCredits(report.apple_credits || []);

  // S4 Work 关系（复用 album 版的渲染，结构相同）
  const wr = report.work_relations || { status: "skipped", notice: "" };
  const wrCount = $("#song-work-count");
  if (wrCount) {
    wrCount.textContent = (wr.apple_credits || []).length ? `Apple Credits ${wr.apple_credits.length} 曲`
      : (wr.status === "skipped" ? "未查询" : `${wr.work_count || 0} work / ${wr.relation_count || 0} 关系`);
  }
  $("#song-work-relations").innerHTML = renderWorkRelations(wr);

  // S5 歌词候选
  const lc = report.lyrics_candidates || [];
  $("#song-lyrics-candidates").innerHTML = lc.length ? renderLyricsCandidates(lc) : `<div class="empty">没有生成歌词候选（缺少曲目标题）。</div>`;

  // S6 外部链接（track 级）
  const ext = report.external_links || [];
  const extCount = $("#song-external-count");
  if (extCount) extCount.textContent = `${ext.length} 条`;
  $("#song-external-links").innerHTML = ext.length ? `<div class="table-wrap"><table class="external-table"><thead><tr><th>站点</th><th>MusicBrainz 关系类型</th><th>链接</th><th>来源</th></tr></thead><tbody>${ext.map((item) => `<tr><td><strong>${escapeHtml(item.site)}</strong></td><td><code>${escapeHtml(item.relationship)}</code></td><td><a href="${escapeHtml(safeHref(item.url))}" target="_blank" rel="noreferrer">${escapeHtml(item.url)}</a></td><td class="muted">${escapeHtml(item.source)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty">还没有可用的外部链接。</div>`;

  // S7 核对清单
  const items = report.manual_review || [];
  renderChecklist("song-checklist", items, checklistKey(report));

  // S8 Edit note 草稿
  const notes = report.edit_notes || {};
  $("#song-edit-notes").innerHTML = renderEditNotes(notes);

  // S9 诊断
  const songDiagItems = [];
  (report.source_errors || []).forEach((item) => {
    songDiagItems.push(`<div class="diag-item is-error">
      <span class="diag-tag error">${escapeHtml(item.source || "错误")}</span>
      <div class="diag-content">${linkify(item.error)}</div>
    </div>`);
  });
  (report.source_warnings || []).forEach((item) => {
    songDiagItems.push(`<div class="diag-item is-warning">
      <span class="diag-tag warning">${escapeHtml(item.source || "提示")}</span>
      <div class="diag-content">${linkify(item.warning)}</div>
    </div>`);
  });
  (report.api_notes || []).forEach((note) => {
    songDiagItems.push(`<div class="diag-item is-system">
      <span class="diag-tag system">系统</span>
      <div class="diag-content">${linkify(note)}</div>
    </div>`);
  });
  $("#song-diagnostics").innerHTML = songDiagItems.join("") || `<div class="empty">没有诊断信息。</div>`;

  syncBarOffset();
  window.scrollTo({ top: box.offsetTop - 20, behavior: "smooth" });
}

function renderSongCredits(credits) {
  if (!credits.length) {
    return `<div class="diagnostic">Apple 歌曲页面没有抓到 Credits 区块（可能被 WAF 挡或页面结构变化）。词曲作者 / 制作信息请从发行页面或官方渠道人工补齐。</div>`;
  }
  const groupsHtml = (creditGroup) => {
    const itemsHtml = (creditGroup.items || []).map((it) => {
      const roles = (it.roles || []).length ? `（${escapeHtml(it.roles.join("、"))}）` : "";
      return `<div class="wr-rel"><span class="wr-rel-type">${escapeHtml(creditGroup.title || creditGroup.id || "Credits")}</span><span>${escapeHtml(it.name)}</span>${roles ? `<span class="muted">${roles}</span>` : ""}</div>`;
    }).join("");
    return `<div class="wr-credit-group"><div class="wr-credit-head">${escapeHtml(creditGroup.title || creditGroup.id)}</div><div class="wr-rels">${itemsHtml}</div></div>`;
  };
  return credits.map((credit) => `<div class="wr-track">
    <div class="wr-track-head"><strong>${escapeHtml(credit.track || "歌曲")}</strong><a href="${safeHref(credit.source_url || "")}" target="_blank" rel="noreferrer"><code>Apple Music Credits</code></a></div>
    <div class="wr-credit-groups">${(credit.groups || []).map(groupsHtml).join("")}</div>
  </div>`).join("") + `<p class="muted">版权方侧数据；在 MusicBrainz 挂 composer / lyricist / producer 关系时逐条核对。角色名随页面语言变化，按原样保留。</p>`;
}

function renderWorkRelations(wr) {
  const creditsHtml = ((wr && wr.apple_credits) || []).map((credit) => {
    const groupsHtml = (credit.groups || []).map((g) => {
      const itemsHtml = (g.items || []).map((it) => {
        const roles = (it.roles || []).length ? `（${escapeHtml(it.roles.join("、"))}）` : "";
        return `<div class="wr-rel"><span class="wr-rel-type">${escapeHtml(g.title || g.id || "Credits")}</span><span>${escapeHtml(it.name)}</span>${roles ? `<span class="muted">${roles}</span>` : ""}</div>`;
      }).join("");
      return `<div class="wr-credit-group"><div class="wr-credit-head">${escapeHtml(g.title || g.id)}</div><div class="wr-rels">${itemsHtml}</div></div>`;
    }).join("");
    return `<div class="wr-track">
      <div class="wr-track-head">
        <strong>${escapeHtml(credit.track || "歌曲")}</strong>
        <a href="${safeHref(credit.source_url || "")}" target="_blank" rel="noreferrer"><code>Apple Music Credits</code></a>
      </div>
      <div class="wr-credit-groups">${groupsHtml}</div>
    </div>`;
  }).join("");

  if (!wr || (wr.status === "skipped" && !creditsHtml)) {
    return `<div class="diagnostic">${escapeHtml((wr && wr.notice) || "没有可查询的 work 关系。")}</div>`;
  }
  const relLine = (rel, extra = "") => {
    const attr = (rel.attributes || []).length ? ` <span class="muted">（${escapeHtml(rel.attributes.join(", "))}）</span>` : "";
    const mbid = rel.artist_mbid ? ` <a href="https://musicbrainz.org/artist/${escapeHtml(rel.artist_mbid)}" target="_blank" rel="noreferrer"><code>${escapeHtml(rel.artist_mbid.slice(0, 8))}…</code></a>` : "";
    return `<div class="wr-rel"><span class="wr-rel-type">${escapeHtml(rel.type || "?")}</span><span>${escapeHtml(rel.artist || "")}</span>${mbid}${attr}${extra}</div>`;
  };
  const itemsHtml = wr.items.map((item) => {
    const worksHtml = (item.works || []).length ? `<div class="wr-works">${(item.works || []).map((w) => {
      const relsHtml = (w.relations || []).map((rel) => relLine(rel)).join("");
      return `<div class="wr-work">
        <div class="wr-work-head">
          <a href="${safeHref(w.url || "")}" target="_blank" rel="noreferrer"><strong>${escapeHtml(w.title || "(无标题 work)")}</strong></a>
          <span class="pill">${escapeHtml(w.type || "Work")}</span>
          <span class="wr-iswc">${w.iswc ? `<code>${escapeHtml(w.iswc)}</code>` : `<span class="empty">无 ISWC</span>`}</span>
        </div>
        ${relsHtml ? `<div class="wr-rels">${relsHtml}</div>` : `<div class="empty">work 上没有查到 artist 关系</div>`}
      </div>`;
    }).join("")}</div>` : `<div class="empty">没有关联 work（新建 Recording 时可顺便建 Work，注意别与已有同名词条重复）</div>`;
    const recHtml = (item.recording_relations || []).map((rel) => relLine(rel, `<span class="muted">（recording 直接关系）</span>`)).join("");
    const errorHtml = item.error ? `<div class="diagnostic error">查询失败：${escapeHtml(item.error)}</div>` : "";
    return `<div class="wr-track">
      <div class="wr-track-head">
        <strong>${escapeHtml(item.track || "(无标题)")}</strong>
        <a href="${safeHref(item.recording_url || "")}" target="_blank" rel="noreferrer"><code>${escapeHtml(item.recording_mbid || "")}</code></a>
        ${errorHtml}
      </div>
      ${recHtml ? `<div class="wr-rels">${recHtml}</div>` : ""}
      ${worksHtml}
    </div>`;
  }).join("");
  const copyHtml = wr.markdown ? `<div class="lookup-actions"><button class="copy-note" data-note="${escapeHtml(wr.markdown)}">复制 Work 关系 Markdown</button></div>` : "";
  const noticeHtml = wr.notice ? `<div class="diagnostic ok">${escapeHtml(wr.notice)}</div>` : "";
  const creditsSection = creditsHtml ? `<div class="wr-credits"><div class="wr-credits-title">Apple Music Credits（版权方侧数据，MB 有没有都不影响）</div>${creditsHtml}</div>` : "";
  const mbSection = itemsHtml ? `<div class="wr-mb">${itemsHtml}</div>` : "";
  return `${noticeHtml}${creditsSection}${mbSection}${copyHtml}<p class="muted">只查询不建库：MusicBrainz 的编辑需要登录账号；Apple Credits 是版权方页面数据，请在 Add work / 编辑页人工核对后挂载。</p>`;
}

function renderLyricsCandidates(items) {
  const rows = items.map((item) => {
    const links = (item.links || []).map((l) => `<a class="lyric-link" href="${safeHref(l.url)}" target="_blank" rel="noreferrer">${escapeHtml(l.site)}</a>`).join("");
    return `<div class="lyr-track"><strong>${escapeHtml(item.track)}</strong>${item.artist ? `<span class="muted">— ${escapeHtml(item.artist)}</span>` : ""}<span class="lyr-links">${links}</span></div>`;
  }).join("");
  return `<div class="lyr-block"><div class="lyr-title">Lyrics URL relationship 候选（MB 白名单站点，先建好 Work/Recording 再挂）</div>${rows}<p class="muted">MB 的 lyrics relationship 只允许白名单站点（Genius / Musixmatch / LyricsTranslate 及日文歌词站等）；点击进入各站搜索页，确认歌词页后把最终 URL 挂到 Work / Recording 的 lyrics 关系上。</p></div>`;
}

// ------------------------------------------------------------------ 核对清单勾选
//
// 勾选状态要跨刷新保留，所以落 sessionStorage（不是 localStorage：核对进度属于
// 「这一次建库会话」，关掉标签页就该重新确认一遍，而不是永远显示为已完成）。
//
// 键用**输入 URL 列表**而不是标题/MBID：用户常常在拿到 release id 之前就开始核对，
// 那时 MBID 还是空的；URL 是用户自己贴进来的，从第一次查询起就稳定。
// 多行输入按行排序后再拼，避免「同样两条链接换个顺序」被当成另一张专辑。
const CHECK_STORAGE_PREFIX = "sleeve.checklist.";

function checklistKey(report) {
  const urls = splitUrls((report && report.input && report.input.urls) || [])
    .map((url) => url.trim().toLowerCase())
    .sort();
  return urls.length ? urls.join("|") : "";
}

function loadCheckedIndexes(key) {
  if (!key) return new Set();
  try {
    const raw = sessionStorage.getItem(CHECK_STORAGE_PREFIX + key);
    const parsed = raw ? JSON.parse(raw) : [];
    return new Set(Array.isArray(parsed) ? parsed.filter((n) => Number.isInteger(n)) : []);
  } catch {
    // 隐私模式 / 存储被禁 / 内容是脏数据 —— 一律当作「没有勾过」，不能让整页崩掉
    return new Set();
  }
}

function saveCheckedIndexes(key, checked) {
  if (!key) return;
  try {
    sessionStorage.setItem(CHECK_STORAGE_PREFIX + key, JSON.stringify([...checked].sort((a, b) => a - b)));
  } catch {
    /* ignore */
  }
}

// 当前报告的清单勾选状态。渲染清单时重建，change 时更新。
// baseFields 也放这里：重算进度时要原样传回 renderRail，单独开一个全局变量
// 会被「无参调用 renderRail」顺手清零（默认参数 0），进度条就会莫名跳一下。
let checklistState = { key: "", checked: new Set(), total: 0, baseFields: 0 };

function renderChecklist(containerId, items, key) {
  const box = $(`#${containerId}`);
  if (!box) return;
  const checked = loadCheckedIndexes(key);
  checklistState = { ...checklistState, key, checked, total: items.length };
  box.innerHTML = items.map((item, index) => `<label class="check"><input type="checkbox" data-check="${index}"${checked.has(index) ? " checked" : ""} /><span><span class="check-title">${escapeHtml(item.label)}</span><br/><span class="check-reason">${escapeHtml(item.reason)}</span></span></label>`).join("")
    || `<div class="empty">没有核对项。</div>`;
  syncChecklistProgress();
}

// 勾选 → 更新待勾计数与左栏进度条。
//
// 原先进度条把 manual_review 全量算作「未完成」，勾选框只是视觉摆设：
// 勾完所有项，进度条一格都不动。这里把「已勾掉的项」从 open 里扣掉。
function syncChecklistProgress() {
  const { total, checked, baseFields } = checklistState;
  const remaining = Math.max(0, total - checked.size);
  for (const id of ["#review-count", "#song-review-count"]) {
    const node = $(id);
    if (!node) continue;
    node.textContent = remaining ? `${remaining} 项待勾` : "已核对完";
    node.classList.toggle("is-alert", remaining > 0);
  }
  // 只有专辑报告左栏才有进度条。单曲报告的左栏是 SONG INDEX，没有 rail-progress，
  // 此时 #rail-progress-value 命中的是**隐藏的**专辑左栏 —— 去改它等于用单曲的
  // baseFields 污染专辑报告的进度，切回专辑时会看到一次莫名的跳变。
  if (currentReport && currentReport.report_type !== "song") renderRail(currentReport, baseFields);
}

// 左导航：完成度与待确认项汇总
function renderRail(report, baseFields = 0) {
  checklistState.baseFields = baseFields;
  const missing = (report.missing_fields || []).length;
  const conflicts = (report.source_comparison || []).filter((row) => row.status === "conflict").length;
  const errors = (report.source_errors || []).length;
  const reviews = (report.manual_review || []).length;
  // 已勾掉的核对项不再算「待办」—— 否则勾选框对进度条毫无影响
  const reviewsOpen = Math.max(0, reviews - checklistState.checked.size);
  // 基数 = 实际渲染的发行字段 + 对比字段（调用方传入），每一项人工核对再算 1 项。
  // 原来写死 21（注释说 15 + 6），与 fields 的实际条数已经对不上 —— 进度条一开始就是错的
  const total = baseFields + reviews;
  const open = missing + conflicts + errors + reviewsOpen;
  const percent = total > 0 ? Math.round(Math.max(0, Math.min(1, (total - open) / total)) * 100) : 0;

  const value = $("#rail-progress-value");
  const bar = $("#rail-progress-bar");
  if (value) value.textContent = `${percent}%`;
  if (bar) bar.style.width = `${percent}%`;

  const risks = [
    conflicts ? `${conflicts} 个字段来源冲突` : "",
    missing ? `${missing} 项发行字段待补` : "",
    reviewsOpen ? `${reviewsOpen} 项需人工核对` : "",
    errors ? `${errors} 个来源查询失败` : ""
  ].filter(Boolean);

  const box = $("#rail-risk");
  if (!box) return;
  box.classList.toggle("hidden", !risks.length);
  const title = $("#rail-risk-title");
  const list = $("#rail-risk-list");
  if (title) title.textContent = `${risks.length} 类待确认`;
  if (list) list.innerHTML = risks.map((item) => `<div>· ${escapeHtml(item)}</div>`).join("");
}

/*
 * 把吸顶工具栏的实测高度写回 CSS 变量 --bar-h。
 *
 * 左导航的 sticky top 与锚点 scroll-margin-top 都必须退到工具栏下方，但工具栏高度
 * 不是常数：桌面单行按钮 111px，1000px 档按钮换两行 143px，标题长了还会再高。
 * 之前这两处在 CSS 里写死 104px（按「约 80px 的工具栏」估的），于是左导航顶部
 * 有 19~51px 被压进工具栏底下、「REPORT INDEX / 建库完成度」被吃掉，
 * 锚点落点的卡片顶边也会钻进条下。统一改成脚本实测，别再写死数字。
 */
function syncBarOffset() {
  // 专辑 / 单曲两种报告各有一个 .reportbar，同一时间只有一个可见。
  // 取「可见」的那个的实测高度，避免隐藏栏（高度 0）把变量清掉。
  const bars = document.querySelectorAll(".reportbar");
  let height = 0;
  bars.forEach((bar) => {
    if (bar.offsetParent === null) return;
    height = Math.max(height, Math.round(bar.getBoundingClientRect().height));
  });
  if (!height) return;
  document.documentElement.style.setProperty("--bar-h", `${height}px`);
}

(function watchBarOffset() {
  const bars = document.querySelectorAll(".reportbar");
  if (!bars.length) return;
  syncBarOffset();
  // 标题改写、按钮换行、字体加载完成都会改变工具栏高度，用 ResizeObserver 盯住
  if ("ResizeObserver" in window) bars.forEach((bar) => new ResizeObserver(syncBarOffset).observe(bar));
  window.addEventListener("resize", syncBarOffset);
})();

/*
 * 工具栏是否已经吸顶，写回 .is-stuck（工具栏与它前面的遮罩一起切）。
 *
 * styles.css 里 .reportbar-shade 是一层铺在工具栏之下的毛玻璃：工具栏吸顶后与
 * 视口顶部之间有 12px 缝隙，滚动时卡片会从缝里露出来（看起来像穿过了工具栏），
 * 需要盖住。但工具栏还没吸顶时它在文档流里，遮罩显出来会盖住工具栏下方的卡片，
 * 所以必须等真正吸顶再显示。判据就是「工具栏顶边已经贴到它自己的 sticky top」。
 * 滚动事件按 rAF 合并，避免每个 scroll 事件都同步读布局。
 */
(function watchBarStuck() {
  const bars = Array.from(document.querySelectorAll(".reportbar"));
  if (!bars.length) return;
  const stickyTop = () => parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--s3")) || 0;
  let ticking = false;
  const update = () => {
    ticking = false;
    const top = stickyTop();
    bars.forEach((bar) => {
      // 隐藏的报告区（offsetParent 为 null）不参与；≤980px 那一档工具栏非 sticky，也不显示遮罩
      const stuck = bar.offsetParent !== null
        && getComputedStyle(bar).position === "sticky"
        && bar.getBoundingClientRect().top <= top + 0.5;
      bar.classList.toggle("is-stuck", stuck);
      // 遮罩是工具栏的前一个兄弟，跟着一起切
      const shade = bar.previousElementSibling;
      if (shade && shade.classList.contains("reportbar-shade")) shade.classList.toggle("is-stuck", stuck);
    });
  };
  const onScroll = () => {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(update);
  };
  update();
  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("resize", onScroll, { passive: true });
})();

function hasMultipleDiscs(tracks) {
  return new Set((tracks || []).map((track) => track.disc).filter(Boolean)).size > 1;
}

function trackNumberLabel(track, index, multiDisc) {
  const number = track.number || String(index + 1);
  // 多碟时写成「碟-轨」；MusicBrainz 的 Track Parser 仍按每碟单独粘贴
  return multiDisc && track.disc ? `${track.disc}-${number}` : number;
}

function reportMarkdown(report) {
  const r = report.release;
  const multiDisc = hasMultipleDiscs(report.tracks);
  const lines = [
    `# ${r.title || "MusicBrainz 建库资料"}`, "", `- Artist: ${r.artist || ""}`, `- Release group: ${r.release_group || ""}`,
    `- Primary type: ${r.primary_type || ""}`, `- Secondary types: ${(r.secondary_types || []).join(", ")}`, `- Status: ${r.status || ""}`,
    `- Language / Script: ${r.language || ""} / ${r.script || ""}`, `- Date: ${r.date || ""}`, `- Country: ${r.country || ""}`,
    `- Label / imprint: ${r.label || ""}`, `- Catalog number: ${r.catalog_number || ""}`, `- Barcode: ${r.barcode || r.barcode_status || ""}`,
    `- Packaging: ${r.packaging || ""}`, `- Format: ${r.format || ""}`, `- Cover: ${r.cover_art_url || "待确认"}`, "",
    "## Tracklist", "", "| # | Title | Artist Credit | Length | ISRC | Recording |", "|---:|---|---|---:|---|---|",
    ...(report.tracks || []).map((t, index) => `| ${trackNumberLabel(t, index, multiDisc)} | ${t.title || ""} | ${t.artist || "跟随发行艺人"} | ${t.length || ""} | ${t.isrc || ""} | ${t.recording_mbid || "新建/待确认"} |`), "",
    "### Track Parser（可直接粘进 MusicBrainz）", "", "```text", trackParserText(report), "```", "",
    "### Track Parser（带艺人，VA/合辑用）", "", "```text", trackParserText(report, true), "```", "",
    "## Manual review checklist", "", ...(report.manual_review || []).map((item) => `- [ ] ${item.label}：${item.reason}`), "",
    "## External links (Add release)", "", "| Site | MusicBrainz relationship | URL | Source |", "|---|---|---|---|",
    ...(report.external_links || []).map((item) => `| ${item.site} | \`${item.relationship}\` | ${item.url} | ${item.source} |`),
    ...((report.external_platform_search || []).length ? ["", "### 待补平台（搜索入口）", "", ...(report.external_platform_search || []).map((item) => `- ${item.name} 搜索: ${item.url}`), ...(report.external_platform_search_note ? ["", `> ${report.external_platform_search_note}`] : [])] : []), "",
    ...((report.duplicates || []).length ? ["## MusicBrainz 已有同条码的发行（不要重复建）", "", ...report.duplicates.map((item) => `- ${item.url} — ${item.title}（${item.artist || ""}，${item.date || ""}，${item.track_count || "?"} 轨）｜已挂：${(item.linked_sites || []).join("、") || "无"}｜本张还缺：${(item.missing_sites || []).join("、") || "无"}`), ""] : []),
    "## Release events", "", `- mode: ${report.release_events.mode}`, `- date: ${report.release_events.date}`, `- source: ${report.release_events.source}`, ...(report.release_events.countries || []).map((item) => `- ${item.code}${item.name ? ` ${item.name}` : ""}${item.date ? ` (${item.date})` : ""}`), "",
    ...(report.annotation && report.annotation.combined ? ["## Annotation", "", "```text", report.annotation.combined, "```", ""] : []),
    ...((report.artist_credits || []).length ? ["## Artist credits", "", "| 名称 | MBID | 范围 | 来源 |", "|---|---|---|---|", ...report.artist_credits.map((item) => `| ${item.name} | ${item.mbid || "未确认"} | ${item.scope}${item.track ? ` ${item.track}` : ""} | ${item.source || ""} |`), ""] : []),
    ...((report.release_group_candidates || []).length ? ["## Release group 候选", "", ...report.release_group_candidates.map((item) => `- ${item.url} — ${item.title}（${item.primary_type || "?"}，${item.artist || ""}，${item.release_count} 个发行）`), ""] : []),
    "## Sources", "", ...(report.sources || []).map((source) => `- ${source.name}: ${source.url || ""}`), "",
    "## Edit notes", "", ...Object.entries(report.edit_notes || {}).flatMap(([name, note]) => [`### ${name}`, "", "```text", note, "```", ""]),
    "## Limitations", "", ...(report.confidence.notes || []).map((note) => `- ${note}`), ...(report.source_warnings || []).map((item) => `- ${item.source}: ${item.warning}`), ...(report.source_errors || []).map((item) => `- ${item.source}: ${item.error}`)
  ];
  return lines.join("\n");
}

function trackParserText(report, withArtists = false) {
  return (report.tracks || []).map((track, index) => {
    const number = track.number || String(index + 1);
    const title = track.title || "";
    const length = track.length ? ` (${track.length})` : "";
    // 单艺人专辑用纯「序号. 标题 (时长)」；带艺人时用「序号. 标题 - 艺人 (时长)」
    const artist = withArtists && track.artist ? ` - ${track.artist}` : "";
    return `${number}. ${title}${artist}${length}`;
  }).join("\n");
}

function xmlEscape(value) {
  return String(value ?? "").replace(/[&<>\"']/g, (char) => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&apos;"}[char]));
}

function reportXml(report) {
  const r = report.release;
  const sources = (report.sources || []).map((source) => `    <source name="${xmlEscape(source.name)}" status="${xmlEscape(source.status)}">${xmlEscape(source.url)}</source>`).join("\n");
  const tracks = (report.tracks || []).map((track) => `    <track number="${xmlEscape(track.number)}" disc="${xmlEscape(track.disc)}" length="${xmlEscape(track.length)}" isrc="${xmlEscape(track.isrc)}" recording-mbid="${xmlEscape(track.recording_mbid)}"><title>${xmlEscape(track.title)}</title><artist-credit>${xmlEscape(track.artist || "跟随发行艺人")}</artist-credit></track>`).join("\n");
  const checks = (report.manual_review || []).map((item) => `    <check key="${xmlEscape(item.key)}" label="${xmlEscape(item.label)}" reason="${xmlEscape(item.reason)}" />`).join("\n");
  const duplicateXml = (report.duplicates || []).map((item) => `    <release mbid="${xmlEscape(item.release_mbid)}" linked-sites="${xmlEscape((item.linked_sites || []).join(", "))}" missing-sites="${xmlEscape((item.missing_sites || []).join(", "))}" track-count="${xmlEscape(item.track_count)}"><title>${xmlEscape(item.title)}</title><artist>${xmlEscape(item.artist)}</artist></release>`).join("\n");
  const eventXml = ((report.release_events || {}).countries || []).map((item) => `    <event code="${xmlEscape(item.code)}" name="${xmlEscape(item.name)}" date="${xmlEscape(item.date)}" />`).join("\n");
  const creditXml = (report.artist_credits || []).map((item) => `    <artist name="${xmlEscape(item.name)}" mbid="${xmlEscape(item.mbid)}" scope="${xmlEscape(item.scope)}" track="${xmlEscape(item.track)}" source="${xmlEscape(item.source)}" />`).join("\n");
  const annotationXml = xmlEscape((report.annotation || {}).combined).replace(/^/gm, "    ");
  const externals = (report.external_links || []).map((item) => `    <link site="${xmlEscape(item.site)}" relationship="${xmlEscape(item.relationship)}" source="${xmlEscape(item.source)}">${xmlEscape(item.url)}</link>`).join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>\n<!-- Sleeve building worksheet. This is not a direct MusicBrainz submission payload. -->\n<sleeve-workbook generated-at="${xmlEscape(report.generated_at)}">\n  <release>\n    <title>${xmlEscape(r.title)}</title>\n    <artist>${xmlEscape(r.artist)}</artist>\n    <release-group>${xmlEscape(r.release_group)}</release-group>\n    <primary-type>${xmlEscape(r.primary_type)}</primary-type>\n    <secondary-types>${xmlEscape((r.secondary_types || []).join(", "))}</secondary-types>\n    <status>${xmlEscape(r.status)}</status>\n    <language>${xmlEscape(r.language)}</language>\n    <script>${xmlEscape(r.script)}</script>\n    <date>${xmlEscape(r.date)}</date>\n    <country>${xmlEscape(r.country)}</country>\n    <label>${xmlEscape(r.label)}</label>\n    <catalog-number>${xmlEscape(r.catalog_number)}</catalog-number>\n    <barcode>${xmlEscape(r.barcode)}</barcode>\n    <packaging>${xmlEscape(r.packaging)}</packaging>\n    <format>${xmlEscape(r.format)}</format>\n    <cover-art-url>${xmlEscape(r.cover_art_url)}</cover-art-url>\n    <musicbrainz-release-mbid>${xmlEscape(r.musicbrainz_release_mbid)}</musicbrainz-release-mbid>\n    <musicbrainz-release-group-mbid>${xmlEscape(r.musicbrainz_release_group_mbid)}</musicbrainz-release-group-mbid>\n  </release>\n  <tracklist>\n${tracks}\n  </tracklist>\n  <sources>\n${sources}\n  </sources>\n  <external-links>\n${externals}\n  </external-links>\n  <duplicates>\n${duplicateXml}\n  </duplicates>\n  <release-events mode="${xmlEscape((report.release_events || {}).mode)}" date="${xmlEscape((report.release_events || {}).date)}" source="${xmlEscape((report.release_events || {}).source)}">\n${eventXml}\n  </release-events>\n  <artist-credits>\n${creditXml}\n  </artist-credits>\n  <annotation mode="manual-review-only">\n${annotationXml}\n  </annotation>\n  <manual-review>\n${checks}\n  </manual-review>\n</sleeve-workbook>\n`;
}

function checklistMarkdown(report) {
  return [`# ${report.release.title || "MusicBrainz 建库核对清单"}`, "", `> 这是一份人工核对清单，生成时间：${report.generated_at}`, "", ...(report.manual_review || []).map((item) => `- [ ] ${item.label}\n  - ${item.reason}`), "", "## 来源冲突", ...(report.source_comparison || []).filter((row) => row.status !== "match").map((row) => `- ${row.field}：${row.note}${row.values.length ? `（${row.values.map((item) => `${item.source}=${item.value}`).join("；")}）` : ""}`), "",     "## 提交前提醒", ...(report.confidence.notes || []).map((note) => `- ${note}`), ...(report.source_warnings || []).map((item) => `- ${item.source}：${item.warning}`)].join("\n");
}

function download(filename, content, type) {
  const blob = new Blob([content], { type });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
}

function collectUrls() {
  return splitUrls($("#source-urls").value || "");
}

const lookupButton = $("#lookup-form button.primary");

async function runLookup() {
  const manualCatalog = manualCatalogValue;
  const urls = collectUrls();
  const status = $("#status");
  const textarea = $("#source-urls");
  const skeleton = $("#lookup-skeleton");

  if (!urls.length) {
    status.className = "status-indicator error";
    status.textContent = "请粘贴至少一个来源链接";
    if (textarea) {
      textarea.classList.remove("shake-error");
      void textarea.offsetWidth;
      textarea.classList.add("shake-error");
      setTimeout(() => textarea.classList.remove("shake-error"), 400);
      textarea.focus();
    }
    showToast("请粘贴至少一个来源链接", "error");
    return;
  }
  status.className = "status-indicator";
  // 查询要走好几家外部服务，慢的时候十几秒。把已等待时间显出来，别让人以为卡死了。
  const startedAt = Date.now();
  const workingText = "正在查询输入链接、Apple/iTunes、Spotify 和 MusicBrainz…";
  const tickStatus = () => {
    status.textContent = `${workingText}（已等待 ${Math.round((Date.now() - startedAt) / 1000)} 秒）`;
  };
  tickStatus();
  const statusTimer = setInterval(tickStatus, 1000);
  if (lookupButton) {
    lookupButton.disabled = true;
    lookupButton.classList.add("is-loading");
  }
  if (skeleton && $("#results").classList.contains("hidden") && $("#song-results").classList.contains("hidden")) {
    skeleton.classList.remove("hidden");
  }
  try {
    const response = await apiFetch("/api/lookup", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ urls, catalog: manualCatalog }) });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "查询失败");
    if (data.needs_selection) {
      status.className = "status-indicator error";
      status.textContent = data.reason || "无法解析该链接，请换一个站点链接再试";
      return;
    }
    if (skeleton) skeleton.classList.add("hidden");
    renderReport(data);
    // 把查询条件写回地址栏：万一报告页被导航走（例如点开外部链接），按返回键还能自动重跑
    try {
      const params = new URLSearchParams();
      // 每个链接单独一个 urls 参数：join(",") 会把查询参数里带逗号的链接截断
      urls.forEach((url) => params.append("urls", url));
      if (manualCatalog) params.set("catalog", manualCatalog);
      history.replaceState(null, "", `${location.pathname}?${params.toString()}`);
    } catch (error) { /* file:// 等环境不允许改地址栏时忽略 */ }
    status.className = "status-indicator ok";
    status.textContent = "资料已生成，请逐项核对";
  } catch (error) {
    status.className = "status-indicator error";
    status.textContent = error.message;
    showToast(error.message, "error");
  } finally {
    clearInterval(statusTimer);
    if (skeleton) skeleton.classList.add("hidden");
    if (lookupButton) {
      lookupButton.disabled = false;
      lookupButton.classList.remove("is-loading");
    }
  }
}

$("#lookup-form").addEventListener("submit", (event) => {
  event.preventDefault();
  runLookup();
});
if (lookupButton) lookupButton.addEventListener("click", () => runLookup());

// 键盘快捷键：Ctrl+Enter / Cmd+Enter 快捷提交
const sourceUrlsInput = $("#source-urls");
if (sourceUrlsInput) {
  sourceUrlsInput.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      runLookup();
    }
  });
}

// 输入框快捷辅助胶囊：粘贴剪贴板 / 填入示例 / 清空
$("#btn-paste-clipboard")?.addEventListener("click", async () => {
  try {
    const text = await navigator.clipboard.readText();
    if (text && text.trim()) {
      const input = $("#source-urls");
      if (input) {
        input.value = input.value ? `${input.value.trim()}\n${text.trim()}` : text.trim();
        showToast("已粘贴剪贴板链接");
      }
    } else {
      showToast("剪贴板中没有文本内容");
    }
  } catch (error) {
    showToast("浏览器未授予剪贴板权限，请用 Ctrl+V 粘贴");
  }
});

const SAMPLE_URLS = "https://music.apple.com/jp/album/yakusoku-single/6820802797";
$("#btn-sample-urls")?.addEventListener("click", () => {
  const input = $("#source-urls");
  if (input) {
    input.value = SAMPLE_URLS;
    showToast("已填入示例链接");
  }
});

$("#btn-clear-urls")?.addEventListener("click", () => {
  const input = $("#source-urls");
  if (input) {
    input.value = "";
    input.focus();
    const status = $("#status");
    if (status) {
      status.className = "status-indicator";
      status.textContent = "等待输入";
    }
    showToast("已清空输入框");
  }
});

document.addEventListener("click", (event) => {
  const clearCatalog = event.target.closest(".clear-catalog");
  if (clearCatalog) {
    // 清掉手工品番后重跑：报告的品番会回到自动抓取的结果，地址栏里的 catalog 参数
    // 也会在 runLookup 的 replaceState 里被丢掉（手工值为空时不再写入）。
    manualCatalogValue = "";
    runLookup();
    return;
  }
  const useCatalog = event.target.closest(".use-catalog");
  if (useCatalog) {
    manualCatalogValue = useCatalog.dataset.value || "";
    runLookup();
    return;
  }
  const copyRg = event.target.closest(".copy-rg-mbid");
  if (copyRg) {
    const mbid = copyRg.dataset.mbid || "";
    const title = copyRg.dataset.title || "";
    if (mbid) {
      if (currentReport && currentReport.release) {
        currentReport.release.musicbrainz_release_group_mbid = mbid;
        if (title) currentReport.release.release_group = title;
        renderMbRadar(currentReport);
      }
      navigator.clipboard.writeText(mbid).then(() => {
        showToast(`✓ 已绑定并复制发行组 MBID: ${mbid}`);
      });
    }
    return;
  }
});

let noticeTimer = 0;

function showNotice(text) {
  let box = document.getElementById("link-notice");
  if (!box) {
    box = document.createElement("div");
    box.id = "link-notice";
    box.className = "link-notice";
    document.body.appendChild(box);
  }
  box.textContent = text;
  box.classList.add("show");
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => box.classList.remove("show"), 8000);
}

let toastTimer = 0;

function hideToast() {
  const toast = $("#toast");
  if (!toast || toast.classList.contains("hidden")) return;
  toast.classList.add("toast-dismissing");
  clearTimeout(toastTimer);
  setTimeout(() => {
    toast.className = "toast hidden";
  }, 220);
}

function showToast(message, type = "success", duration = 2400) {
  const toast = $("#toast");
  if (!toast) return;
  const msgEl = toast.querySelector(".toast-msg") || toast;
  const iconEl = toast.querySelector(".toast-icon");
  const barEl = toast.querySelector(".toast-progress-bar");

  if (msgEl) msgEl.textContent = message;
  if (iconEl) iconEl.textContent = type === "error" ? "✕" : "✓";

  toast.className = `toast ${type === "error" ? "toast-error" : ""}`;
  void toast.offsetWidth;
  toast.classList.add("show");

  clearTimeout(toastTimer);

  if (barEl) {
    barEl.style.transition = "none";
    barEl.style.transform = "scaleX(1)";
    void barEl.offsetWidth;
    barEl.style.transition = `transform ${duration}ms linear`;
    barEl.style.transform = "scaleX(0)";
  }

  toastTimer = setTimeout(hideToast, duration);
}

// 复制成功的原地高亮：加 .is-copied，1.3 秒后去掉。
//
// **必须自己管计时器**：连点两次 ISRC 时，两个 setTimeout 都会到点执行，
// 第一个就把高亮摘掉了 —— 表现为「点下去没反应」或「高亮闪一下就没」。
// 真实场景（按住回车连点、或脚本批量触发）很容易触发，所以这里用
// dataset 记住当前的计时器 id，新的一次先清掉旧的。
function flashCopied(element) {
  if (!element) return;
  element.classList.add("is-copied");
  const timerKey = "copyFlashTimer";
  const previous = element.dataset[timerKey];
  if (previous) clearTimeout(Number(previous));
  element.dataset[timerKey] = String(setTimeout(() => {
    element.classList.remove("is-copied");
    delete element.dataset[timerKey];
  }, 1300));
}

// 复制到剪贴板，三级降级：Clipboard API → execCommand 旧通道 → 选中文本兜底。
// 注：http + 非 localhost 的环境里 navigator.clipboard 是 undefined（非 secure context），
// 早期实现会把整段内容塞进 notice，长文本（如 Markdown）会铺满页面；现在一律先走旧通道。
function legacyCopy(text) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.left = "-9999px";
  ta.style.top = "0";
  document.body.appendChild(ta);
  ta.select();
  ta.setSelectionRange(0, ta.value.length);
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch (error) {
    ok = false;
  }
  if (ok) {
    document.body.removeChild(ta);
  } else {
    // execCommand 也失败：保留选中状态并提示手动复制，别把内容摊进页面。
    showNotice("剪贴板被浏览器拒绝，内容已选中：请按 Ctrl+C（Mac 上 ⌘+C）复制。");
    ta.focus({ preventScroll: true });
    setTimeout(() => {
      if (ta.parentNode) ta.parentNode.removeChild(ta);
    }, 60000);
  }
  return ok;
}

async function copyText(text, button, original) {
  let ok = false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      // clipboard 权限提示被忽略时 writeText 可能永不返回（挂起），加超时降级
      await Promise.race([
        navigator.clipboard.writeText(text),
        new Promise((_, reject) => setTimeout(() => reject(new Error("clipboard timeout")), 1500)),
      ]);
      ok = true;
    }
  } catch (error) {
    ok = false;
  }
  if (!ok) ok = legacyCopy(text);
  if (ok) {
    // 原地**不改按钮文字**。
    //
    // 曾经的做法是把按钮文字换成「已复制」再换回来，但它只有 3 个汉字，
    // 而原文字普遍是 5~6 个（「复制 Markdown」「下载核对清单」）。文字宽度一变，
    // 按钮宽度就变，后面所有按钮跟着左移 —— 工具栏一排六个按钮同时被顶一次，
    // 肉眼看到的是「整排按钮抖了一下」。
    //
    // 反馈改由全局 Toast 承担（见 showToast），按钮本身只做一次高亮：
    // 加 .is-copied 让它短暂变色，尺寸不变，因此不产生任何位移。
    if (button) {
      flashCopied(button);
    }
    showToast(original ? `已复制：${original}` : "已复制到剪贴板");
    return;
  }
  if (button) button.classList.remove("is-copied");
}

$("#copy-tracklist").addEventListener("click", async (event) => {
  if (!currentReport) return;
  await copyText(trackParserText(currentReport), event.target, "复制 Track Parser 格式");
});

$("#copy-tracklist-artist").addEventListener("click", async (event) => {
  if (!currentReport) return;
  await copyText(trackParserText(currentReport, true), event.target, "复制（带艺人）");
});

$("#download-tracklist").addEventListener("click", () => {
  if (!currentReport) return;
  download(`${currentReport.release.title || "tracklist"}-track-parser.txt`, trackParserText(currentReport), "text/plain;charset=utf-8");
});

$("#copy-external").addEventListener("click", async () => {
  if (!currentReport) return;
  const text = (currentReport.external_links || []).map((item) => `${item.relationship}\t${item.url}`).join("\n");
  await copyText(text, $("#copy-external"), "复制全部链接");
});

function songMarkdown(report) {
  if (report && report.markdown) return report.markdown;
  // 后端没生成时兜底：极简结构
  const s = (report || {}).song || {};
  const lines = [`# ${s.title || "单曲资料"}`, "", `- Artist: ${s.artist || ""}`, `- 所属专辑: ${s.album || ""}`];
  (report.external_links || []).forEach((item) => lines.push(`- ${item.site}: ${item.url}`));
  return lines.join("\n") + "\n";
}

function songFileName(report) {
  const title = ((report || {}).song || {}).title || "musicbrainz-song";
  return title.replace(/[^\w\u4e00-\u9fa5-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60) || "musicbrainz-song";
}

$("#copy-song-markdown").addEventListener("click", async () => {
  if (!currentReport) return;
  await copyText(songMarkdown(currentReport), $("#copy-song-markdown"), "复制 Markdown");
});
$("#download-song-markdown").addEventListener("click", () => currentReport && download(`${songFileName(currentReport)}.md`, songMarkdown(currentReport), "text/markdown;charset=utf-8"));
$("#download-song-json").addEventListener("click", () => currentReport && download(`${songFileName(currentReport)}.json`, JSON.stringify(currentReport, null, 2), "application/json;charset=utf-8"));

$("#copy-markdown").addEventListener("click", async () => {
  if (!currentReport) return;
  await copyText(reportMarkdown(currentReport), $("#copy-markdown"), "复制 Markdown");
});
$("#download-markdown").addEventListener("click", () => currentReport && download(`${currentReport.release.title || "musicbrainz-report"}.md`, reportMarkdown(currentReport), "text/markdown;charset=utf-8"));
const dlChecklist = $("#download-checklist");
if (dlChecklist) dlChecklist.addEventListener("click", () => currentReport && download(`${currentReport.release.title || "musicbrainz-checklist"}-checklist.md`, checklistMarkdown(currentReport), "text/markdown;charset=utf-8"));
$("#download-xml").addEventListener("click", () => currentReport && download(`${currentReport.release.title || "musicbrainz-workbook"}.xml`, reportXml(currentReport), "application/xml;charset=utf-8"));
$("#download-json").addEventListener("click", () => currentReport && download(`${currentReport.release.title || "musicbrainz-report"}.json`, JSON.stringify(currentReport, null, 2), "application/json;charset=utf-8"));

$("#copy-share").addEventListener("click", async (event) => {
  const urls = collectUrls();
  if (!urls.length) return;
  const params = new URLSearchParams();
  urls.forEach((url) => params.append("urls", url));
  const catalog = manualCatalogValue;
  if (catalog) params.set("catalog", catalog);
  await copyText(`${location.origin}${location.pathname}?${params.toString()}`, event.target, "复制分享链接");
});

$("#copy-events").addEventListener("click", async (event) => {
  const codes = ((currentReport || {}).release_events || {}).countries || [];
  await copyText(codes.map((item) => item.code).join(", "), event.target, "复制国家列表");
});

$("#copy-annotation").addEventListener("click", async (event) => {
  await copyText(((currentReport || {}).annotation || {}).combined || "", event.target, "复制 Annotation");
});

document.addEventListener("click", async (event) => {
  // Toast 关闭按钮 (#1-018)
  const toastClose = event.target.closest("#toast .toast-close");
  if (toastClose) {
    hideToast();
    return;
  }

  // 冲突裁决项点击
  const conflictBtn = event.target.closest(".conflict-opt-btn");
  if (conflictBtn && currentReport && currentReport.release) {
    const field = conflictBtn.dataset.field;
    const val = conflictBtn.dataset.val;
    const source = conflictBtn.dataset.source;
    const fieldMap = {
      "Title": "title",
      "Artist": "artist",
      "Release group": "release_group",
      "Primary type": "primary_type",
      "Status": "status",
      "Date": "date",
      "Country": "country",
      "Label / imprint": "label",
      "Catalog number": "catalog_number",
      "Barcode": "barcode"
    };
    const prop = fieldMap[field];
    if (prop) {
      currentReport.release[prop] = val;
      renderReport(currentReport);
      flashCopied(conflictBtn);
      flashShimmerSweep(field);
      showToast(`已将 ${field} 采纳为：${val}（来自 ${source}）`);
    }
    return;
  }

  // 曲目表 Tab 切换 (#1-019)
  const tabBtn = event.target.closest(".tracklist-tabs .tab-btn");
  if (tabBtn) {
    const tab = tabBtn.dataset.tab;
    const tabs = tabBtn.parentElement.querySelectorAll(".tab-btn");
    tabs.forEach((b) => b.classList.toggle("active", b === tabBtn));
    updateTabIndicator(tabBtn);
    const panes = {
      table: $("#tab-pane-table"),
      parser: $("#tab-pane-parser"),
      artist: $("#tab-pane-artist")
    };
    Object.entries(panes).forEach(([key, pane]) => {
      if (pane) {
        const isCurrent = key === tab;
        pane.classList.toggle("hidden", !isCurrent);
        if (isCurrent) {
          pane.style.animation = "none";
          void pane.offsetWidth;
          pane.style.animation = "";
        }
      }
    });
    return;
  }

  // 字段一键复制
  const field = event.target.closest(".field.copyable");
  if (field) {
    const val = field.dataset.copyVal;
    const key = field.dataset.copyKey;
    if (val && val !== "未确认") {
      await copyText(val);
      // 字段本身也给一次短暂高亮：光靠 Toast，用户低头盯着 MB 表单时
      // 可能没注意到右下角飘过什么。字段短暂变色 = 「刚才那一下点对了」。
      flashCopied(field);
      showToast(`已复制 ${key}: ${val}`);
    }
    return;
  }

  // ISRC 一键复制
  const isrc = event.target.closest(".copyable-code");
  if (isrc) {
    const code = isrc.dataset.copy;
    if (code) {
      await copyText(code);
      flashCopied(isrc);
      showToast(`已复制 ISRC: ${code}`);
    }
    return;
  }

  const toAlbum = event.target.closest(".song-to-album");
  if (toAlbum) {
    const url = (toAlbum.dataset.url || "").trim();
    if (url) {
      const input = $("#source-urls");
      if (input) input.value = url;
      runLookup();
    }
    return;
  }
  const events = event.target.closest(".copy-events");
  if (events) {
    await copyText(events.dataset.events || "", events, events.textContent);
    return;
  }
  const rg = event.target.closest(".copy-mbid");
  if (rg) {
    await copyText(rg.dataset.mbid || "", rg, rg.dataset.label || rg.textContent);
    rg.dataset.label = rg.dataset.label || "";
    return;
  }
});

// 分享链接：?urls=...&catalog=... 打开后自动重跑同样的查询
(function restoreSharedQuery() {
  const params = new URLSearchParams(location.search);
  // 新格式是多个 urls 参数，旧格式是一个逗号拼接的字符串，两种都收
  const urls = splitUrls(params.getAll("urls"));
  if (!urls.length) return;
  $("#source-urls").value = urls.join("\n");
  const catalog = params.get("catalog");
  if (catalog) manualCatalogValue = catalog;
  runLookup();
})();
document.addEventListener("click", async (event) => {
  const button = event.target.closest(".copy-note");
  if (!button) return;
  await copyText(button.dataset.note || "", button, button.dataset.label || "Edit Note 草稿");
});

// 核对清单勾选：更新待勾计数 + 左栏进度条，并落 sessionStorage。
// 用事件委托而不是给每个 checkbox 挂监听 —— 清单是整块 innerHTML 重绘的，
// 直接挂监听会在每次重新渲染后全部失效（这是这块原先「勾了没反应」的根因之一）。
document.addEventListener("change", (event) => {
  const box = event.target.closest('input[type="checkbox"][data-check]');
  if (!box) return;
  const index = Number(box.dataset.check);
  if (!Number.isInteger(index)) return;
  if (box.checked) checklistState.checked.add(index);
  else checklistState.checked.delete(index);
  saveCheckedIndexes(checklistState.key, checklistState.checked);
  syncChecklistProgress();
});

// 顶部栏显示当前访问地址
(function showHost() {
  const host = $("#run-host");
  if (host && location.host) host.textContent = `本地运行 · ${location.host}`;
})();

// 手动点击锚点后短暂压制滚动观察器，避免刚高亮就被观察器改回去
let railHighlightUntil = 0;

// 左导航锚点：自己用 scrollIntoView 落位，不依赖浏览器的原生锚点滚动。
// 原生锚点在 body 曾是滚动容器时只会滚到一半；scrollIntoView 会尊重 CSS 的
// scroll-margin-top，落点稳定停在吸顶工具栏下方，并且高亮立刻跟上。
(function railAnchors() {
  const list = document.querySelector("#rail-list");
  if (!list) return;
  list.addEventListener("click", (event) => {
    const link = event.target.closest('a[href^="#"]');
    if (!link) return;
    const target = document.querySelector(link.getAttribute("href"));
    if (!target) return;
    event.preventDefault();
    // 更新地址栏但不触发浏览器的锚点滚动
    history.replaceState(null, "", link.getAttribute("href"));
    railHighlightUntil = Date.now() + 900;
    target.scrollIntoView({ block: "start", behavior: "smooth" });
    list.querySelectorAll("a").forEach((item) => item.classList.toggle("active", item === link));
  });
})();

// 左导航：滚动时高亮当前模块
(function watchCurrentModule() {
  const list = $("#rail-list");
  if (!list || !("IntersectionObserver" in window)) return;
  const links = Array.from(list.querySelectorAll('a[href^="#"]'));
  const targets = links.map((link) => document.querySelector(link.getAttribute("href"))).filter(Boolean);
  if (!targets.length) return;
  const setActive = (id) => links.forEach((link) => link.classList.toggle("active", link.getAttribute("href") === `#${id}`));
  const visible = new Set();
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (entry.isIntersecting) visible.add(entry.target.id);
      else visible.delete(entry.target.id);
    }
    if (!visible.size || Date.now() < railHighlightUntil) return;
    // 并排两卡（如 04 / 05）在同一高度会同时进入判定区；固定取最靠上的那张，
    // 否则高亮会在两张卡之间随机跳
    const topmost = targets
      .filter((target) => visible.has(target.id))
      .reduce((a, b) => (a.getBoundingClientRect().top <= b.getBoundingClientRect().top ? a : b));
    setActive(topmost.id);
  }, { rootMargin: "-8% 0px -70% 0px" });
  targets.forEach((target) => observer.observe(target));
})();

// 内嵌浏览器（预览面板 / IDE webview）会把 target=_blank / window.open 的弹窗「收编」成当前标签页，
// 结果就是点一下链接，辛苦查出来的报告页直接被顶掉。
// 只在那种环境里接管：不弹新窗口、也不跳转，改成复制链接 + 提示，报告页一定保得住；
// 普通浏览器里不动，还是照旧新标签页打开。想直接跳转可用 Ctrl/⌘+点击，或把链接粘到地址栏。
const EMBEDDED_BROWSER = /Electron|Freebuff|Code\/|Electron\//i.test(navigator.userAgent) || "__freebuffSelectors" in window;

document.addEventListener("click", async (event) => {
  if (!EMBEDDED_BROWSER) return;
  const link = event.target.closest("a[href^='http']");
  if (!link || event.defaultPrevented) return;
  // 保留中键 / 修饰键的原生行为，交给浏览器自己处理
  if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  let copied = true;
  try {
    await navigator.clipboard.writeText(link.href);
  } catch (error) {
    copied = false;
  }
  showNotice(`${copied ? "链接已复制到剪贴板" : "链接如下（剪贴板不可用）"}，请粘到浏览器地址栏打开：\n${link.href}\n（这个预览面板会把新窗口换成当前页，直接点会丢失本次报告；确实要跳转请用 Ctrl/⌘ + 点击。）`);
});

// 返回顶部：滚动超过一屏才出现；点击平滑回到顶部（尊重系统「减少动态效果」）。
(function setupToTop() {
  const btn = $("#to-top");
  if (!btn) return;
  const onScroll = () => btn.classList.toggle("show", window.scrollY > 600);
  onScroll();
  window.addEventListener("scroll", onScroll, { passive: true });
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  btn.addEventListener("click", () => window.scrollTo({ top: 0, behavior: reduceMotion ? "auto" : "smooth" }));
})();

// 左上角品牌徽标（Sleeve 图标）：点击返回首页 —— 收起报告区、清掉分享链接参数、回到空白引导态。
$(".brand").addEventListener("click", () => {
  $("#results")?.classList.add("hidden");
  $("#song-results")?.classList.add("hidden");
  $("#staging-empty")?.classList.remove("hidden");
  document.body.classList.remove("has-results");
  currentReport = null;
  try { history.replaceState(null, "", location.pathname); } catch (error) { /* ignore */ }
  const sourceInput = $("#source-urls");
  if (sourceInput) sourceInput.value = "";
  const status = $("#status");
  if (status) {
    status.className = "status-indicator";
    status.textContent = "等待输入";
  }
  const sourcesEl = $("#sources");
  if (sourcesEl) sourcesEl.innerHTML = '<div class="empty-hint">暂无已抓取的数据源。</div>';
  const coverSourcesEl = $("#cover-sources");
  if (coverSourcesEl) coverSourcesEl.innerHTML = "";
  $("#lookup-skeleton")?.classList.add("hidden");
  showToast("已重置工作台并返回首页");
});

// MusicBrainz 一键填报与分屏伴侣模式按钮绑定
$("#btn-mb-seed-top")?.addEventListener("click", () => seedToMusicBrainz(currentReport));
$("#btn-mb-seed-main")?.addEventListener("click", () => seedToMusicBrainz(currentReport));
$("#btn-companion-toggle")?.addEventListener("click", toggleCompanionMode);

// 数据源用量小徽标（右下角）：Soundcharts 配额余量。
// 只在配了 Soundcharts 且用量可查时显示；未配置、查询失败或用量格式异常都静默隐藏。
// 跟随 apiFetch 的鉴权：开了 SLEEVE_AUTH 时凭据失效会自动弹回登录层。
async function loadUsageBadge() {
  const badge = $("#usage-badge");
  if (!badge) return;
  try {
    const response = await apiFetch("/api/usage", { cache: "no-store" });
    if (!response.ok) return;
    const data = await response.json().catch(() => ({}));
    const sc = data.sources && data.sources.soundcharts;
    if (!sc || !sc.configured || !sc.usage || !sc.usage.quota) return;
    const { remaining, limit } = sc.usage.quota;
    if (typeof remaining !== "number" || typeof limit !== "number") return;
    badge.textContent = `Soundcharts 配额 ${remaining}/${limit}`;
    badge.classList.toggle("usage-low", limit > 0 && remaining / limit < 0.2);
    badge.classList.remove("hidden");
  } catch (error) { /* 用量显示失败不打扰主流程 */ }
}

// 启动认证检查、命令面板与工作流 Tab 监听

// ---------------------------------------------------------------
// 通行密钥（WebAuthn）与账户设置
// ---------------------------------------------------------------
const b64uToBuffer = (text) => {
  const padded = String(text).replace(/-/g, "+").replace(/_/g, "/") + "===".slice((String(text).length + 3) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (c) => c.charCodeAt(0)).buffer;
};
const bufferToB64u = (buffer) => {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  bytes.forEach((b) => { binary += String.fromCharCode(b); });
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const credentialToJson = (cred) => ({
  id: cred.id,
  rawId: bufferToB64u(cred.rawId),
  type: cred.type,
  response: Object.fromEntries(Object.entries({
    clientDataJSON: cred.response.clientDataJSON,
    attestationObject: cred.response.attestationObject,
    authenticatorData: cred.response.authenticatorData,
    signature: cred.response.signature,
    userHandle: cred.response.userHandle,
  }).filter(([, v]) => v).map(([k, v]) => [k, bufferToB64u(v)])),
});

async function passkeyLogin() {
  if (!window.PublicKeyCredential) { showLogin("此浏览器不支持通行密钥"); return; }
  try {
    const optRes = await fetch("/api/auth/passkey/login/options", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    const options = await optRes.json();
    options.challenge = b64uToBuffer(options.challenge);
    options.allowCredentials = (options.allowCredentials || []).map((c) => ({ ...c, id: b64uToBuffer(c.id) }));
    const cred = await navigator.credentials.get({ publicKey: options });
    const res = await fetch("/api/auth/passkey/login/verify", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ credential: credentialToJson(cred) }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.token) { showLogin(data.error || "通行密钥登录失败"); return; }
    clearStoredAuth();
    setStoredToken(data.token);
    try { localStorage.setItem(AUTH_AT_KEY, String(Date.now())); } catch { /* ignore */ }
    if (typeof data.auth_ttl === "number") authTtl = data.auth_ttl;
    hideLogin();
  } catch (error) {
    const msg = error && error.name === "NotAllowedError"
      ? "通行密钥登录被取消或超时，请重试或改用密码"
      : "通行密钥失败：" + ((error && (error.name + " " + error.message)) || error);
    showLogin(msg); showToast(msg, "error");
  }
}

const settingsError = (message) => {
  const el = $("#settings-error");
  if (el) { el.textContent = message || ""; el.hidden = !message; }
};

async function loadSettings() {
  settingsError("");
  try {
    const res = await apiFetch("/api/auth/settings");
    const data = await res.json();
    if ($("#settings-username")) $("#settings-username").value = data.username || "";
    const list = $("#passkey-list");
    if (list) {
      list.innerHTML = (data.passkeys || []).length
        ? data.passkeys.map((k) => `<div class="passkey-item"><span>${escapeHtml(k.name || "通行密钥")}</span><button type="button" data-passkey-delete="${escapeHtml(k.id)}">删除</button></div>`).join("")
        : "尚未注册通行密钥";
      list.querySelectorAll("[data-passkey-delete]").forEach((btn) => btn.addEventListener("click", async () => {
        const current = $("#settings-current").value;
        if (!current) { settingsError("删除通行密钥前请先填当前密码"); return; }
        const r = await apiFetch("/api/auth/passkey/delete", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: btn.dataset.passkeyDelete, current_password: current }) });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) settingsError(d.error || "删除失败"); else loadSettings();
      }));
    }
  } catch { settingsError("设置加载失败"); }
}

function setupSettings() {
  const overlay = $("#settings-overlay");
  if (!overlay) return;
  $("#btn-settings")?.addEventListener("click", () => { overlay.classList.remove("hidden"); loadSettings(); });
  $("#settings-close")?.addEventListener("click", () => overlay.classList.add("hidden"));
  overlay.addEventListener("click", (e) => { if (e.target === overlay) overlay.classList.add("hidden"); });
  $("#settings-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const username = $("#settings-username").value.trim();
    const current = $("#settings-current").value;
    const next = $("#settings-new").value;
    try {
      const res = await apiFetch("/api/auth/settings", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, current_password: current, new_password: next }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { settingsError(data.error || "保存失败"); return; }
      // 同步本地 Basic 凭据，后续请求不掉登录
      setStoredAuth(btoa(unescape(encodeURIComponent(`${username}:${next || current}`))));
      clearStoredToken();
      try { localStorage.setItem(AUTH_AT_KEY, String(Date.now())); } catch { /* ignore */ }
      $("#settings-current").value = ""; $("#settings-new").value = "";
      settingsError("已保存");
      loadSettings();
    } catch { settingsError("保存失败，请重试"); }
  });
  $("#passkey-register")?.addEventListener("click", async () => {
    if (!window.PublicKeyCredential) { settingsError("此浏览器不支持通行密钥"); return; }
    try {
      settingsError("正在准备通行密钥注册…");
      const fetchOptions = async () => {
        const optRes = await apiFetch("/api/auth/passkey/register/options", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
        const options = await optRes.json();
        options.challenge = b64uToBuffer(options.challenge);
        options.user.id = b64uToBuffer(options.user.id);
        options.excludeCredentials = (options.excludeCredentials || []).map((c) => ({ ...c, id: b64uToBuffer(c.id) }));
        return options;
      };
      let cred;
      try {
        cred = await navigator.credentials.create({ publicKey: await fetchOptions() });
      } catch (firstError) {
        // Bitwarden 等第三方通行密钥提供方对 hints/extensions 偶有不兼容并抛泛型 Error，
        // 降级为最小参数集（新 challenge）自动重试一次。
        if (!firstError || firstError.name === "NotAllowedError" || firstError.name === "InvalidStateError") throw firstError;
        settingsError("首次注册被拒绝，正在用兼容参数重试…");
        const minimal = await fetchOptions();
        delete minimal.hints; delete minimal.extensions;
        minimal.authenticatorSelection = { residentKey: "preferred", requireResidentKey: false, userVerification: "preferred" };
        cred = await navigator.credentials.create({ publicKey: minimal });
      }
      const res = await apiFetch("/api/auth/passkey/register/verify", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: $("#passkey-name").value.trim(), credential: credentialToJson(cred) }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) settingsError(data.error || "注册失败");
      else { $("#passkey-name").value = ""; settingsError("通行密钥已注册"); loadSettings(); }
    } catch (error) {
      const msg = error && error.name === "NotAllowedError"
        ? "通行密钥注册被取消或超时，请重试"
        : "通行密钥失败：" + ((error && (error.name + " " + error.message)) || error);
      settingsError(msg); showToast(msg, "error");
    }
  });
  $("#settings-logout")?.addEventListener("click", async () => {
    try { await apiFetch("/api/auth/logout", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }); } catch { /* ignore */ }
    clearStoredAuth(); clearStoredToken();
    overlay.classList.add("hidden");
    showLogin();
  });
  $("#login-passkey")?.addEventListener("click", passkeyLogin);
}
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", setupSettings);
else setupSettings();

initAuth().finally(loadUsageBadge);
initCmdPalette();
initStageTabs();

window.addEventListener("resize", () => {
  const activeTab = document.querySelector(".tracklist-tabs .tab-btn.active");
  if (activeTab) updateTabIndicator(activeTab);
  const activeStage = document.querySelector(".staging-tabs-nav .stage-tab.active");
  if (activeStage) {
    const ind = document.querySelector(".staging-tabs-nav .stage-indicator");
    if (ind) {
      ind.style.width = `${activeStage.offsetWidth}px`;
      ind.style.transform = `translateX(${activeStage.offsetLeft - 6}px)`;
    }
  }
});
