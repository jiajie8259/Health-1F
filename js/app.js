// ============================================================================
// 健康記事 · app.js
// ============================================================================
import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import {
  getFirestore, collection, doc, addDoc, updateDoc, deleteDoc,
  onSnapshot, query, orderBy, where, getDocs, getDoc, setDoc, serverTimestamp
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js";
import { firebaseConfig, appConfig } from "./firebase-config.js";

const app = initializeApp(firebaseConfig);
const db = getFirestore(app);
// 注意：附件改為壓縮後以 base64 存進 Firestore（見下方 fileToAttachment），
// 不使用 Firebase Storage —— 因為自 2026/2/3 起 Storage 必須升級到 Blaze
// 付費方案（需連結信用卡）才能使用，Spark 免費方案已不支援。

// ----------------------------------------------------------------------------
// Constants
// ----------------------------------------------------------------------------
const CATEGORY_LABELS = { symptom: "症狀", visit: "就診", exam: "檢查", med: "用藥", note: "備註" };
const SELECTABLE_CATEGORIES = ["symptom", "visit", "exam"]; // 用藥／備註已停用，僅保留 CATEGORY_LABELS.med/.note 供舊資料顯示
const CATEGORY_ICONS = { symptom: "🩹", visit: "🏥", exam: "🔬", med: "💊", note: "📝" };
const STATUS_LABELS = { active: "治療中", tracking: "追蹤中", done: "已完成" };
const PERSON_LABELS = { mother: "媽媽", father: "爸爸", other: "其他" };
const SELECTABLE_PERSONS = ["mother", "father"]; // 其他已停用，僅保留 PERSON_LABELS.other 供舊資料顯示
const ATTACH_MAX_BYTES = 700 * 1024; // 單一附件上限（base64 編碼後），確保單一 Firestore 文件不超過大小限制
const ATTACHMENTS_COLLECTION = "attachments";

const KEYWORDS = {
  symptom: ["痛", "癢", "腫", "咳嗽", "發燒", "頭暈", "噁心", "嘔吐", "疲倦", "喘", "麻", "酸", "拉肚子", "便秘", "失眠", "食慾", "水腫", "出血", "紅疹"],
  visit: ["看診", "掛號", "門診", "醫生", "醫師", "醫院", "診所", "回診", "急診", "轉診"],
  exam: ["檢查", "抽血", "X光", "X 光", "超音波", "報告", "斷層", "核磁共振", "MRI", "CT", "心電圖", "內視鏡"],
  med: ["藥", "服用", "劑量", "mg", "顆", "錠", "針劑", "打針", "副作用"]
};

// Sensitive pattern redaction: Taiwan ID, phone numbers, common NHI-card-like long digit runs
const SENSITIVE_PATTERNS = [
  { re: /\b[A-Za-z][12]\d{8}\b/g, label: "身分證字號" },
  { re: /\b09\d{2}[- ]?\d{3}[- ]?\d{3}\b/g, label: "手機號碼" },
  { re: /\b0\d{1,2}[- ]?\d{3,4}[- ]?\d{4}\b/g, label: "電話號碼" }
];

function redact(text) {
  if (!text) return { text: "", hits: 0 };
  let hits = 0;
  let out = text;
  // 先處理有明確欄位標籤的識別資料（健保匯出報告常見：病患姓名、病歷號碼、出生日期）
  const LABELED = [
    /(病患姓名|受檢者姓名|姓名)\s*[:：]\s*\S+/g,
    /(病歷號碼|病歷号碼|病歷編號)\s*[:：]\s*\S+/g,
    /(出生日期)\s*[:：]\s*[\d/\-]+/g
  ];
  LABELED.forEach(re => {
    out = out.replace(re, (m, label) => { hits++; return `${label}：████`; });
  });
  for (const p of SENSITIVE_PATTERNS) {
    out = out.replace(p.re, (m) => { hits++; return "█".repeat(Math.min(m.length, 10)); });
  }
  return { text: out, hits };
}

// ----------------------------------------------------------------------------
// Small utilities
// ----------------------------------------------------------------------------
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("show");
  setTimeout(() => t.classList.remove("show"), 2200);
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

function todayStr() {
  const d = new Date();
  return d.toISOString().slice(0, 10);
}

function fmtDateLabel(dateStr) {
  const d = new Date(dateStr + "T00:00:00");
  const wd = ["日", "一", "二", "三", "四", "五", "六"][d.getDay()];
  return `${d.getFullYear()}年${d.getMonth() + 1}月${d.getDate()}日（週${wd}）`;
}
function fmtShortDate(dateStr) {
  const d = new Date(dateStr + "T00:00:00");
  return `${d.getMonth() + 1}/${d.getDate()}`;
}

// ============================================================================
// Auth gate (password hash stored in Firestore settings/access)
// ============================================================================
const ACCESS_DOC = () => doc(db, appConfig.settingsCollection, "access");
let lockMode = "enter"; // "enter" | "set"

async function initLockScreen() {
  const snap = await getDoc(ACCESS_DOC());
  const confirmInput = $("#lock-input-confirm");
  if (!snap.exists()) {
    lockMode = "set";
    $("#lock-title").textContent = "設定密碼";
    $("#lock-sub").textContent = "第一次使用，請設定一組全家共用的密碼";
    $("#lock-submit").textContent = "設定密碼並進入";
    confirmInput.style.display = "block";
  } else {
    lockMode = "enter";
    $("#lock-title").textContent = "輸入密碼";
    $("#lock-sub").textContent = "請輸入家人共用密碼";
    $("#lock-submit").textContent = "進入";
    confirmInput.style.display = "none";
  }

  if (localStorage.getItem("hj_unlocked") === "1" && snap.exists()) {
    unlockApp();
  }
}

async function handleLockSubmit() {
  const pw = $("#lock-input").value.trim();
  const err = $("#lock-error");
  err.textContent = "";
  if (!pw) { err.textContent = "請輸入密碼"; return; }

  if (lockMode === "set") {
    const pw2 = $("#lock-input-confirm").value.trim();
    if (pw.length < 4) { err.textContent = "密碼至少 4 碼"; return; }
    if (pw !== pw2) { err.textContent = "兩次輸入的密碼不一致"; return; }
    const hash = await sha256Hex(pw);
    await setDoc(ACCESS_DOC(), { hash, createdAt: serverTimestamp() });
    localStorage.setItem("hj_unlocked", "1");
    unlockApp();
  } else {
    const snap = await getDoc(ACCESS_DOC());
    const hash = await sha256Hex(pw);
    if (snap.exists() && snap.data().hash === hash) {
      localStorage.setItem("hj_unlocked", "1");
      unlockApp();
    } else {
      err.textContent = "密碼錯誤，請再試一次";
    }
  }
}

function unlockApp() {
  $("#lock-screen").style.display = "none";
  $("#app-shell").classList.add("active");
  initUserIdentity();
  startRecordsListener();
  startConditionsListener();
}

// 危險操作（例如「清除舊資料」）再次要求輸入密碼，用的是跟鎖定畫面同一組雜湊，
// 避免誤觸就把已匯入資料整批刪掉。取消輸入視為放棄操作。
async function confirmWithAccessPassword(promptText) {
  const pw = prompt(promptText || "此操作需要再次輸入家人共用密碼以確認：");
  if (pw === null) return false; // 使用者取消
  if (!pw.trim()) { toast("請輸入密碼"); return false; }
  try {
    const snap = await getDoc(ACCESS_DOC());
    if (!snap.exists()) { toast("尚未設定密碼，請先從鎖定畫面設定"); return false; }
    const hash = await sha256Hex(pw.trim());
    if (snap.data().hash !== hash) { toast("密碼錯誤，已取消操作"); return false; }
    return true;
  } catch (err) {
    console.error(err);
    toast("密碼驗證失敗，請稍後再試");
    return false;
  }
}

$("#lock-submit").addEventListener("click", handleLockSubmit);
$("#lock-input").addEventListener("keydown", (e) => { if (e.key === "Enter" && lockMode === "enter") handleLockSubmit(); });
$("#lock-input-confirm").addEventListener("keydown", (e) => { if (e.key === "Enter") handleLockSubmit(); });
$("#lock-app-btn").addEventListener("click", () => {
  localStorage.removeItem("hj_unlocked");
  location.reload();
});

// ============================================================================
// User identity (localStorage-based, shared pattern across family apps)
// ============================================================================
function initUserIdentity() {
  let name = localStorage.getItem("hj_user_name");
  if (!name) {
    name = prompt("第一次使用，請輸入你的稱呼（例如：小明）") || "家人";
    localStorage.setItem("hj_user_name", name);
  }
  $("#user-name-label").textContent = name;
  $("#user-avatar").textContent = name.slice(0, 1);
}
function currentUser() { return localStorage.getItem("hj_user_name") || "家人"; }

// ============================================================================
// Records state + Firestore listener
// ============================================================================
let allRecords = [];
let currentView = "timeline";
let activeCategoryFilters = new Set();
let activeStatusFilters = new Set();
let activePersonFilters = new Set();
let searchTerm = "";
let selectedTimelineDate = null; // 橫向時間軸目前選取的日期

function startRecordsListener() {
  const q = query(collection(db, appConfig.recordsCollection), orderBy("date", "desc"));
  onSnapshot(q, (snap) => {
    allRecords = snap.docs.map(d => ({ id: d.id, ...d.data() }));
    renderAll();
    if (currentRoute === "condition") renderConditionPage();
  }, (err) => {
    console.error(err);
    toast("讀取資料發生問題，請確認 Firebase 設定");
  });
}

// ============================================================================
// 病症（conditions）狀態 + Firestore 監聽
// ============================================================================
let allConditions = [];
let conditionPersonFilter = "mother";
let selectedConditionId = null;
let selectedConditionDate = null; // 病症詳細頁的橫向時間軸目前選取日期，切換病症時要重置

function startConditionsListener() {
  const q = query(collection(db, appConfig.conditionsCollection), orderBy("updatedAt", "desc"));
  onSnapshot(q, (snap) => {
    allConditions = snap.docs.map(d => ({ id: d.id, ...d.data() }));
    renderConditionSidebar();
    if (currentRoute === "condition") renderConditionPage();
    syncConditionSelectOptions();
  }, (err) => {
    console.error(err);
    toast("讀取病症資料發生問題");
  });
}

// 從標題推導「病症/主題」關鍵字：NHI 匯入的標題常是「機構｜診斷」，取後半段；
// 用藥標題是「機構｜用藥（疾病）」，取括號內容。手動/GPT 紀錄則直接用標題本身。
// （目前用於「掛入既有紀錄」面板的比對建議。）
function deriveConditionKey(record) {
  let t = (record.title || "").trim();
  const barIdx = t.indexOf("｜");
  if (barIdx >= 0) t = t.slice(barIdx + 1).trim();
  const medMatch = t.match(/^用藥（(.+)）$/);
  if (medMatch) t = medMatch[1];
  return t || "其他";
}

function filteredRecords() {
  return allRecords.filter(r => {
    if (activeCategoryFilters.size && !activeCategoryFilters.has(r.category)) return false;
    if (activeStatusFilters.size && !activeStatusFilters.has(r.status)) return false;
    if (activePersonFilters.size && !activePersonFilters.has(r.person || "other")) return false;
    if (searchTerm) {
      const hay = [r.title, r.description, (r.tags || []).join(" "), CATEGORY_LABELS[r.category], PERSON_LABELS[r.person]].join(" ").toLowerCase();
      if (!hay.includes(searchTerm.toLowerCase())) return false;
    }
    return true;
  });
}

function renderAll() {
  renderRings();
  renderCounts();
  if (currentView === "timeline") renderTimeline(); else renderList();
}

// ----------------------------------------------------------------------------
// 側邊欄「病症快速索引」— 列出真實的病症（conditions），點擊直接跳到健康狀況頁
// ----------------------------------------------------------------------------
function renderConditionSidebar() {
  const el = $("#condition-sidebar");
  if (!el) return;
  const order = ["mother", "father"];
  let html = "";
  order.forEach(p => {
    const list = allConditions.filter(c => c.person === p);
    if (!list.length) return;
    html += `<div class="condition-person-block">
      <div class="condition-person-name"><span class="person-pill ${p}">${PERSON_LABELS[p]}</span></div>`;
    list.forEach(c => {
      html += `<div class="condition-item" data-id="${c.id}" data-person="${p}" title="${escapeHtml(c.name)}">
        <span>${escapeHtml(c.name)}</span><span class="status-pill ${c.status}" style="font-size:9.5px;padding:2px 6px;">${STATUS_LABELS[c.status] || ""}</span></div>`;
    });
    html += `</div>`;
  });
  if (!html) html = `<div class="condition-empty-hint">尚未建立病症，到「健康狀況」頁新增後這裡會列出快速連結。</div>`;
  el.innerHTML = html;
  el.querySelectorAll(".condition-item").forEach(item => {
    item.addEventListener("click", () => {
      conditionPersonFilter = item.dataset.person;
      selectedConditionId = item.dataset.id;
      selectedConditionDate = null;
      setRoute("condition");
    });
  });
}

// ----------------------------------------------------------------------------
// Health rings (signature element)
// ----------------------------------------------------------------------------
function renderRings() {
  const total = allRecords.length || 1;
  const c = { active: 0, tracking: 0, done: 0 };
  allRecords.forEach(r => { if (c[r.status] !== undefined) c[r.status]++; });
  $("#count-active").textContent = c.active;
  $("#count-tracking").textContent = c.tracking;
  $("#count-done").textContent = c.done;

  const rings = [
    { r: 44, color: "var(--status-active)", pct: c.active / total },
    { r: 33, color: "var(--status-tracking)", pct: c.tracking / total },
    { r: 22, color: "var(--status-done)", pct: c.done / total }
  ];
  let svg = "";
  rings.forEach(ring => {
    const circ = 2 * Math.PI * ring.r;
    const dash = Math.max(circ * ring.pct, ring.pct > 0 ? 4 : 0);
    svg += `<circle cx="50" cy="50" r="${ring.r}" fill="none" stroke="var(--divider-soft)" stroke-width="7"/>`;
    svg += `<circle cx="50" cy="50" r="${ring.r}" fill="none" stroke="${ring.color}" stroke-width="7"
      stroke-dasharray="${dash} ${circ}" stroke-linecap="round"
      transform="rotate(-90 50 50)" />`;
  });
  svg += `<text x="50" y="54" text-anchor="middle" font-size="15" font-weight="800" fill="var(--text-primary)">${allRecords.length}</text>`;
  $("#rings-svg").innerHTML = svg;
}

function renderCounts() {
  const n = filteredRecords().length;
  $("#record-count-sub").textContent = n === 0 ? "尚無紀錄" : `共 ${n} 筆紀錄`;
}

// ----------------------------------------------------------------------------
// Timeline view
// ----------------------------------------------------------------------------
// 從紀錄推導「就診場所」：健保匯入的紀錄第一個標籤就是機構名稱；
// 手動/GPT 紀錄沒有這個資訊來源，回傳 null，讓呼叫端自行決定如何顯示。
function derivePlace(record) {
  if (record.source === "nhi-import" && record.tags && record.tags[0]) return record.tags[0];
  return null;
}

// 主診斷常用語簡化表：健保申報用的診斷全名（含分型、修飾語）對一般人來說太長太專業，
// 時間軸方塊空間有限，這裡把常見慢性病／健檢類別對照成一般人熟悉的簡稱。
// 依序比對，符合就直接回傳對應常用語；比對不到才進入下面的「去除冗詞」規則。
const DIAGNOSIS_SIMPLIFY_MAP = [
  { test: (s) => s.includes("腫瘤") && s.includes("篩檢"), label: "腫瘤篩檢" },
  { test: (s) => s.includes("流行性感冒") || s.includes("流感"), label: "流行性感冒" },
  { test: (s) => s.includes("骨質疏鬆"), label: "骨質疏鬆" },
  { test: (s) => s.includes("高血壓"), label: "高血壓" },
  { test: (s) => s.includes("糖尿病"), label: "糖尿病" },
  { test: (s) => s.includes("高血脂") || s.includes("血脂異常") || s.includes("高脂血症"), label: "高血脂" },
  { test: (s) => s.includes("痔"), label: "痔瘡" },
  { test: (s) => s.includes("白內障"), label: "白內障" },
  { test: (s) => s.includes("大腸鏡") || s.includes("結腸鏡"), label: "大腸鏡檢查" },
  { test: (s) => s.includes("肺炎"), label: "肺炎" },
  { test: (s) => s.includes("氣喘"), label: "氣喘" },
  { test: (s) => s.includes("退化性") && s.includes("關節"), label: "退化性關節炎" },
  { test: (s) => s.includes("腎功能不全") || s.includes("慢性腎臟病"), label: "腎臟病" },
  { test: (s) => s.includes("心律不整"), label: "心律不整" },
  { test: (s) => s.includes("攝護腺") || s.includes("前列腺"), label: "攝護腺疾病" },
  { test: (s) => s.includes("胃食道逆流"), label: "胃食道逆流" },
];
function simplifyDiagnosis(raw) {
  if (!raw) return raw;
  const hit = DIAGNOSIS_SIMPLIFY_MAP.find(r => r.test(raw));
  if (hit) return hit.label;
  // 對照表找不到時，退而求其次：去掉常見的開頭動詞、括號附註、後半段修飾語，
  // 讓字串至少精簡一點，而不是整句健保診斷全名塞進小方塊裡。
  let s = raw
    .replace(/^來院接受/, "")
    .replace(/^確認|^確診/, "")
    .replace(/[（(][^）)]*[）)]/g, "") // 移除括號附註，例如「(原發性)」
    .replace(/未伴有.*$/, "")
    .replace(/併其他表徵.*$/, "")
    .replace(/併發.*$/, "")
    .replace(/合併.*$/, "")
    .replace(/之篩檢$/, "篩檢")
    .replace(/之$/, "")
    .trim();
  if (!s) s = raw;
  return s.length > 10 ? s.slice(0, 10) + "…" : s;
}

function renderTimeline() {
  renderHorizontalTimeline($("#timeline-view"), filteredRecords(), () => selectedTimelineDate, (v) => { selectedTimelineDate = v; }, renderTimeline);
}

// 可重複使用的橫向時間軸渲染器：時間軸頁、病症詳細頁都用這個。
// getSelected/setSelected 讓兩處各自維護自己的「目前選取日期」狀態，互不影響。
function renderHorizontalTimeline(el, records, getSelected, setSelected, rerenderFn) {
  if (!records.length) {
    el.innerHTML = emptyStateHtml();
    return;
  }
  const groups = {};
  records.forEach(r => { (groups[r.date] = groups[r.date] || []).push(r); });
  const dates = Object.keys(groups).sort((a, b) => b.localeCompare(a)); // 最新在左

  let selected = getSelected();
  if (!selected || !groups[selected]) { selected = dates[0]; setSelected(selected); }

  let lastYear = null;
  const stripHtml = dates.map(date => {
    const items = groups[date];
    const cats = [...new Set(items.map(i => i.category))];
    const active = date === selected;
    const year = date.slice(0, 4);
    let yearDivider = "";
    if (year !== lastYear) {
      const label = lastYear ? `${lastYear}年 ｜ ${year}年` : `${year}年`;
      yearDivider = `<div class="h-year-divider"><span class="yd-icon">📅</span><span class="yd-years">${label}</span></div>`;
      lastYear = year;
    }
    const places = [...new Set(items.map(derivePlace).filter(Boolean))];
    const mainDiag = items.map(i => i.meta && i.meta.mainDiagnosis).find(Boolean);
    const doctor = items.map(i => i.meta && i.meta.doctor).find(Boolean);
    const isRefill = items.some(i => i.meta && i.meta.isRefill);
    const institutionText = places.length ? (places.length > 2 ? `${places.slice(0, 2).join("、")}等` : places.join("、")) : "";
    const diagText = mainDiag ? simplifyDiagnosis(mainDiag) : "";
    const fallbackText = (!institutionText && !diagText) ? `${items.length}筆` : "";
    const placeTitle = [institutionText, diagText].filter(Boolean).join(" ｜ ") || fallbackText;
    const badgeBits = [];
    if (isRefill) badgeBits.push(`<span class="h-badge refill">🔁連續處方</span>`);
    if (doctor) badgeBits.push(`<span class="h-badge doctor">👨‍⚕️${escapeHtml(doctor)}</span>`);
    return `${yearDivider}
      <div class="h-timeline-marker ${active ? "active" : ""}" data-date="${date}">
        <div class="date-label">${fmtShortDate(date)}</div>
        <div class="h-dots">${cats.slice(0, 4).map(c => `<span class="dot" style="background:var(--c-${c})"></span>`).join("")}</div>
        <div class="h-place" title="${escapeHtml(placeTitle)}">
          ${institutionText ? `<div class="h-place-inst">${escapeHtml(institutionText)}</div>` : ""}
          ${diagText ? `<div class="h-place-diag">${escapeHtml(diagText)}</div>` : (fallbackText ? `<div class="h-place-diag">${escapeHtml(fallbackText)}</div>` : "")}
        </div>
        ${badgeBits.length ? `<div class="h-badges">${badgeBits.join("")}</div>` : ""}
      </div>`;
  }).join("");

  const detailItems = groups[selected] || [];
  const summaryHtml = daySummaryHtml(detailItems);
  const detailHtml = `
    <div class="timeline-date-label">${fmtDateLabel(selected)}</div>
    ${summaryHtml}
    ${detailItems.map(cardHtml).join("")}
  `;

  el.innerHTML = `
    <div class="h-timeline">${stripHtml}</div>
    <div class="h-timeline-detail">${detailHtml}</div>
  `;

  el.querySelectorAll(".h-timeline-marker").forEach(m => {
    m.addEventListener("click", () => {
      setSelected(m.dataset.date);
      rerenderFn();
    });
  });
  const activeMarker = el.querySelector(".h-timeline-marker.active");
  if (activeMarker) activeMarker.scrollIntoView({ inline: "center", block: "nearest" });

  el.querySelectorAll(".record-card").forEach(card => {
    card.addEventListener("click", () => openEditModal(card.dataset.id));
  });
}

// 當天的簡要摘要（開單醫師／連續處方箋／主診斷／次診斷／醫囑／用藥），
// 只在有明確資料時才顯示對應那一行；完全沒有 meta 資訊的紀錄（手動/GPT）不會出現在這裡。
function daySummaryHtml(items) {
  const metaItems = items.filter(i => i.meta && (i.meta.mainDiagnosis || i.meta.doctor || i.meta.isRefill || (i.meta.subDiagnosis && i.meta.subDiagnosis.length) || (i.meta.orders && i.meta.orders.length) || (i.meta.medications && i.meta.medications.length)));
  if (!metaItems.length) return "";
  const row = (label, val) => val ? `<div class="ds-row"><span class="ds-label">${label}</span><span class="ds-val">${val}</span></div>` : "";
  return `<div class="day-summary">
    ${metaItems.map(r => `
      <div class="day-summary-card">
        <div class="ds-title">${escapeHtml(r.title)}</div>
        ${row("開單醫師", r.meta.doctor ? escapeHtml(r.meta.doctor) : "")}
        ${row("連續處方箋", r.meta.isRefill ? `是（共 ${r.meta.refillCount} 次調劑）` : "")}
        ${row("主診斷", r.meta.mainDiagnosis ? escapeHtml(r.meta.mainDiagnosis) : "")}
        ${row("次診斷", (r.meta.subDiagnosis || []).length ? r.meta.subDiagnosis.map(escapeHtml).join("、") : "")}
        ${row("醫囑", (r.meta.orders || []).length ? r.meta.orders.map(escapeHtml).join("、") : "")}
        ${row("用藥", (r.meta.medications || []).length ? r.meta.medications.map(escapeHtml).join("、") : "")}
      </div>
    `).join("")}
  </div>`;
}

function cardHtml(r) {
  const tags = (r.tags || []).slice(0, 3).map(t => `<span class="tag-pill">${escapeHtml(t)}</span>`).join("");
  const attachCount = r.attachmentCount || 0;
  return `
    <div class="record-card" data-id="${r.id}">
      <div class="record-icon ${r.category}">${CATEGORY_ICONS[r.category] || "📝"}</div>
      <div class="record-body">
        <div class="record-top">
          <div class="record-title">${escapeHtml(r.title || "（未命名）")}</div>
          <div class="record-time">${r.time || ""}</div>
        </div>
        ${r.description ? `<div class="record-desc">${escapeHtml(r.description)}</div>` : ""}
        <div class="record-meta">
          <span class="person-pill ${r.person || "other"}">${PERSON_LABELS[r.person] || "其他"}</span>
          <span class="status-pill ${r.status}">${r.status === "done" ? '<span class="check-mark">✓</span>' : ""}${STATUS_LABELS[r.status] || ""}</span>
          ${tags}
          ${attachCount ? `<span class="attach-badge">📎 ${attachCount}</span>` : ""}
        </div>
      </div>
    </div>`;
}

function emptyStateHtml() {
  return `<div class="empty-state"><div class="emoji">🗒️</div><p>目前沒有符合條件的紀錄，點右下角「＋」新增第一筆吧</p></div>`;
}

// ----------------------------------------------------------------------------
// List view
// ----------------------------------------------------------------------------
function renderList() {
  const el = $("#list-view");
  const recs = filteredRecords();
  if (!recs.length) { el.innerHTML = emptyStateHtml(); return; }
  el.innerHTML = `
    <table class="list-table">
      <thead><tr><th>家人</th><th>日期</th><th>分類</th><th>標題</th><th>狀態</th><th>標籤</th></tr></thead>
      <tbody>
        ${recs.map(r => `
          <tr data-id="${r.id}">
            <td><span class="person-pill ${r.person || "other"}">${PERSON_LABELS[r.person] || "其他"}</span></td>
            <td>${r.date}${r.time ? " " + r.time : ""}</td>
            <td><span class="list-cat-dot" style="background:var(--c-${r.category})"></span>${CATEGORY_LABELS[r.category] || ""}</td>
            <td>${escapeHtml(r.title || "")}</td>
            <td><span class="status-pill ${r.status}">${STATUS_LABELS[r.status] || ""}</span></td>
            <td>${(r.tags || []).map(t => `<span class="tag-pill">${escapeHtml(t)}</span>`).join(" ")}</td>
          </tr>
        `).join("")}
      </tbody>
    </table>`;
  el.querySelectorAll("tr[data-id]").forEach(row => {
    row.addEventListener("click", () => openEditModal(row.dataset.id));
  });
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// ----------------------------------------------------------------------------
// View toggle / filters / search wiring
// ----------------------------------------------------------------------------
$$(".view-toggle button").forEach(btn => {
  btn.addEventListener("click", () => {
    $$(".view-toggle button").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    currentView = btn.dataset.view;
    $("#timeline-view").style.display = currentView === "timeline" ? "" : "none";
    $("#list-view").style.display = currentView === "list" ? "" : "none";
    renderAll();
  });
});

$$("#category-chips .chip").forEach(chip => {
  chip.addEventListener("click", () => {
    const cat = chip.dataset.cat;
    chip.classList.toggle("active");
    if (activeCategoryFilters.has(cat)) activeCategoryFilters.delete(cat); else activeCategoryFilters.add(cat);
    renderAll();
  });
});
$$("#status-chips .chip").forEach(chip => {
  chip.addEventListener("click", () => {
    const st = chip.dataset.status;
    chip.classList.toggle("active");
    if (activeStatusFilters.has(st)) activeStatusFilters.delete(st); else activeStatusFilters.add(st);
    renderAll();
  });
});
$$("#person-chips .chip").forEach(chip => {
  chip.addEventListener("click", () => {
    const p = chip.dataset.person;
    chip.classList.toggle("active");
    if (activePersonFilters.has(p)) activePersonFilters.delete(p); else activePersonFilters.add(p);
    renderAll();
  });
});
$("#search-input").addEventListener("input", (e) => {
  searchTerm = e.target.value.trim();
  renderAll();
});

// ============================================================================
// Navigation (routes)
// ============================================================================
let currentRoute = "condition";
function setRoute(route) {
  currentRoute = route;
  $$('.nav-item').forEach(n => n.classList.toggle("active", n.dataset.route === route));
  $("#page-condition").style.display = route === "condition" ? "" : "none";
  $("#page-timeline").style.display = route === "timeline" ? "" : "none";
  $("#page-import").style.display = route === "import" ? "" : "none";
  $("#fab-add").style.display = route === "timeline" ? "flex" : "none";
  if (route === "condition") renderConditionPage();
}
$$('.nav-item').forEach(item => item.addEventListener("click", () => setRoute(item.dataset.route)));

// ============================================================================
// Add / Edit modal
// ============================================================================
let editingId = null;
let formAttachments = [];
let formCategory = "symptom";
let formStatus = "tracking";
let formPerson = "mother";
let formConditionId = "";

// 依目前選擇的家人，重新整理「歸屬病症」下拉選單的選項
function syncConditionSelectOptions() {
  const sel = $("#f-condition");
  if (!sel) return;
  const options = allConditions.filter(c => c.person === formPerson);
  const current = sel.value;
  sel.innerHTML = `<option value="">— 不歸屬任何病症 —</option>` +
    options.map(c => `<option value="${c.id}">${escapeHtml(c.name)}</option>`).join("");
  sel.value = options.some(c => c.id === (formConditionId || current)) ? (formConditionId || current) : "";
  formConditionId = sel.value;
}

function openAddModal(presetConditionId) {
  editingId = null;
  formAttachments = [];
  formCategory = "symptom";
  formStatus = "tracking";
  formPerson = (presetConditionId && allConditions.find(c => c.id === presetConditionId)?.person) || localStorage.getItem("hj_last_person") || "mother";
  formConditionId = presetConditionId || "";
  $("#modal-title").textContent = "新增紀錄";
  $("#delete-record-btn").style.display = "none";
  $("#f-date").value = todayStr();
  $("#f-time").value = "";
  $("#f-title").value = "";
  $("#f-desc").value = "";
  $("#f-tags").value = "";
  syncCategoryButtons();
  syncStatusButtons();
  syncPersonButtons();
  syncConditionSelectOptions();
  renderAttachList();
  $("#record-modal").classList.add("active");
}

async function openEditModal(id) {
  const r = allRecords.find(x => x.id === id);
  if (!r) return;
  editingId = id;
  formAttachments = [];
  formCategory = r.category || "symptom";
  formStatus = r.status || "tracking";
  formPerson = r.person || "mother";
  formConditionId = r.conditionId || "";
  $("#modal-title").textContent = "編輯紀錄";
  $("#delete-record-btn").style.display = "inline-block";
  $("#f-date").value = r.date || todayStr();
  $("#f-time").value = r.time || "";
  $("#f-title").value = r.title || "";
  $("#f-desc").value = r.description || "";
  $("#f-tags").value = (r.tags || []).join(", ");
  syncCategoryButtons();
  syncStatusButtons();
  syncPersonButtons();
  syncConditionSelectOptions();
  renderAttachList();
  $("#record-modal").classList.add("active");

  // 附件存在獨立的 attachments 集合，開啟編輯視窗時才查詢載入
  try {
    const snap = await getDocs(query(collection(db, ATTACHMENTS_COLLECTION), where("recordId", "==", id)));
    formAttachments = snap.docs.map(d => ({ id: d.id, saved: true, ...d.data() }));
    if (editingId === id) renderAttachList();
  } catch (err) {
    console.error(err);
  }
}

function closeModal() { $("#record-modal").classList.remove("active"); }
$("#modal-close-btn").addEventListener("click", closeModal);
$("#cancel-record-btn").addEventListener("click", closeModal);
$("#fab-add").addEventListener("click", () => openAddModal());

function syncCategoryButtons() {
  $$("#f-category button").forEach(b => b.classList.toggle("active", b.dataset.cat === formCategory));
}
function syncStatusButtons() {
  $$("#f-status button").forEach(b => b.classList.toggle("active", b.dataset.status === formStatus));
}
function syncPersonButtons() {
  $$("#f-person button").forEach(b => b.classList.toggle("active", b.dataset.person === formPerson));
}
$$("#f-category button").forEach(b => b.addEventListener("click", () => { formCategory = b.dataset.cat; syncCategoryButtons(); }));
$$("#f-status button").forEach(b => b.addEventListener("click", () => { formStatus = b.dataset.status; syncStatusButtons(); }));
$$("#f-person button").forEach(b => b.addEventListener("click", () => { formPerson = b.dataset.person; localStorage.setItem("hj_last_person", formPerson); syncPersonButtons(); formConditionId = ""; syncConditionSelectOptions(); }));
$("#f-condition").addEventListener("change", (e) => { formConditionId = e.target.value; });

function fmtBytes(n) {
  if (!n) return "";
  if (n < 1024) return `${n} B`;
  return `${(n / 1024).toFixed(0)} KB`;
}

function renderAttachList() {
  const el = $("#attach-list");
  el.innerHTML = formAttachments.map((a, i) => `
    <div class="attach-row">
      <a href="${a.dataUrl}" target="_blank" rel="noopener">${escapeHtml(a.name)}</a>
      <span class="upload-progress">${fmtBytes(a.size)}</span>
      <button class="attach-remove" data-i="${i}" type="button">移除</button>
    </div>`).join("");
  el.querySelectorAll(".attach-remove").forEach(btn => {
    btn.addEventListener("click", async () => {
      const i = Number(btn.dataset.i);
      const a = formAttachments[i];
      if (a.saved && a.id) {
        try { await deleteDoc(doc(db, ATTACHMENTS_COLLECTION, a.id)); } catch (e) { console.warn(e); }
      }
      formAttachments.splice(i, 1);
      renderAttachList();
    });
  });
}

// 讀檔為 data URL
function readFileAsDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = reject;
    reader.readAsDataURL(file);
  });
}

// base64 字元數換算實際位元組數（粗估）
function base64ByteSize(dataUrl) {
  const commaIdx = dataUrl.indexOf(",");
  const b64 = commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : dataUrl;
  return Math.floor(b64.length * 0.75);
}

// 圖片壓縮：縮小尺寸並轉 JPEG，降低 base64 大小
function compressImage(file, maxDim, quality) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const reader = new FileReader();
    reader.onload = () => { img.src = reader.result; };
    reader.onerror = reject;
    img.onload = () => {
      let { width, height } = img;
      if (width > maxDim || height > maxDim) {
        const scale = maxDim / Math.max(width, height);
        width = Math.round(width * scale);
        height = Math.round(height * scale);
      }
      const canvas = document.createElement("canvas");
      canvas.width = width; canvas.height = height;
      const ctx = canvas.getContext("2d");
      ctx.drawImage(img, 0, 0, width, height);
      resolve(canvas.toDataURL("image/jpeg", quality));
    };
    img.onerror = reject;
    reader.readAsDataURL(file);
  });
}

// 將檔案轉為可存進 Firestore 的附件物件（含大小限制）
async function fileToAttachment(file) {
  if (file.type.startsWith("image/")) {
    let dataUrl = await compressImage(file, 1600, 0.75);
    if (base64ByteSize(dataUrl) > ATTACH_MAX_BYTES) dataUrl = await compressImage(file, 1100, 0.6);
    if (base64ByteSize(dataUrl) > ATTACH_MAX_BYTES) dataUrl = await compressImage(file, 800, 0.5);
    const size = base64ByteSize(dataUrl);
    if (size > ATTACH_MAX_BYTES) throw new Error("TOO_LARGE");
    return { name: file.name, type: "image/jpeg", dataUrl, size };
  } else {
    const dataUrl = await readFileAsDataUrl(file);
    const size = base64ByteSize(dataUrl);
    if (size > ATTACH_MAX_BYTES) throw new Error("TOO_LARGE");
    return { name: file.name, type: file.type, dataUrl, size };
  }
}

$("#upload-btn").addEventListener("click", () => $("#attach-input").click());
$("#attach-input").addEventListener("change", async (e) => {
  const files = Array.from(e.target.files || []);
  if (!files.length) return;
  $("#upload-progress").textContent = "處理中…";
  for (const file of files) {
    try {
      const attachment = await fileToAttachment(file);
      formAttachments.push(attachment);
    } catch (err) {
      if (err && err.message === "TOO_LARGE") {
        toast(`「${file.name}」檔案太大（上限約 ${Math.round(ATTACH_MAX_BYTES / 1024)}KB），請先壓縮後再上傳`);
      } else {
        console.error(err);
        toast("附件處理失敗");
      }
    }
  }
  $("#upload-progress").textContent = "";
  e.target.value = "";
  renderAttachList();
});

$("#save-record-btn").addEventListener("click", async () => {
  const date = $("#f-date").value || todayStr();
  const time = $("#f-time").value || "";
  const title = $("#f-title").value.trim();
  const descRaw = $("#f-desc").value.trim();
  const tags = $("#f-tags").value.split(",").map(t => t.trim()).filter(Boolean);

  if (!title) { toast("請輸入標題"); return; }

  const { text: description, hits } = redact(descRaw);
  const { text: safeTitle } = redact(title);

  const payload = {
    date, time, title: safeTitle, description,
    tags, category: formCategory, status: formStatus, person: formPerson,
    conditionId: formConditionId || null,
    attachmentCount: formAttachments.length,
    createdBy: currentUser(),
    updatedAt: serverTimestamp()
  };

  try {
    let recordId = editingId;
    if (editingId) {
      await updateDoc(doc(db, appConfig.recordsCollection, editingId), payload);
    } else {
      payload.source = "manual";
      payload.createdAt = serverTimestamp();
      const newDoc = await addDoc(collection(db, appConfig.recordsCollection), payload);
      recordId = newDoc.id;
    }
    if (formConditionId) {
      try { await updateDoc(doc(db, appConfig.conditionsCollection, formConditionId), { updatedAt: serverTimestamp() }); } catch (e) { console.warn(e); }
    }
    // 儲存尚未寫入 Firestore 的新附件（已存在的附件不需重寫）
    const newAttachments = formAttachments.filter(a => !a.saved);
    for (const a of newAttachments) {
      await addDoc(collection(db, ATTACHMENTS_COLLECTION), {
        recordId, name: a.name, type: a.type, dataUrl: a.dataUrl, size: a.size,
        createdAt: serverTimestamp()
      });
    }
    if (hits > 0) toast(`已儲存（偵測到 ${hits} 處疑似敏感資料已自動遮蔽）`);
    else toast("已儲存");
    closeModal();
  } catch (err) {
    console.error(err);
    toast("儲存失敗，請確認 Firebase 設定");
  }
});

$("#delete-record-btn").addEventListener("click", async () => {
  if (!editingId) return;
  if (!confirm("確定要刪除這筆紀錄嗎？此操作無法復原。")) return;
  try {
    const attSnap = await getDocs(query(collection(db, ATTACHMENTS_COLLECTION), where("recordId", "==", editingId)));
    await Promise.all(attSnap.docs.map(d => deleteDoc(doc(db, ATTACHMENTS_COLLECTION, d.id))));
    await deleteDoc(doc(db, appConfig.recordsCollection, editingId));
    toast("已刪除");
    closeModal();
  } catch (err) {
    console.error(err);
    toast("刪除失敗");
  }
});

// ============================================================================
// 健康狀況頁（conditions）— 清單、詳細病程、掛入既有紀錄、整理給醫生看
// ============================================================================

function renderConditionPage() {
  if (selectedConditionId) renderConditionDetailView(selectedConditionId);
  else renderConditionListView();
}

function renderConditionListView() {
  $("#condition-detail-view").style.display = "none";
  const listEl = $("#condition-list-view");
  listEl.style.display = "";
  const list = allConditions.filter(c => c.person === conditionPersonFilter);
  $("#condition-count-sub").textContent = list.length ? `共 ${list.length} 個病症` : "尚無病症紀錄";

  if (!list.length) {
    listEl.innerHTML = `<div class="empty-state"><div class="emoji">🩺</div><p>目前沒有建立任何病症，點右上角「＋ 新增病症」開始追蹤（例如白內障、痔瘡）</p></div>`;
    return;
  }
  listEl.innerHTML = `<div class="condition-grid">${list.map(c => {
    const count = allRecords.filter(r => r.conditionId === c.id).length;
    const lastDate = allRecords.filter(r => r.conditionId === c.id).map(r => r.date).sort().slice(-1)[0];
    return `
      <div class="condition-card" data-id="${c.id}">
        <div class="condition-card-top">
          <div class="condition-card-name">${escapeHtml(c.name)}</div>
          <span class="status-pill ${c.status}">${c.status === "done" ? '<span class="check-mark">✓</span>' : ""}${STATUS_LABELS[c.status] || ""}</span>
        </div>
        <div class="condition-card-summary${c.summary ? "" : " empty"}">${c.summary ? escapeHtml(c.summary) : "尚未填寫整體說明"}</div>
        <div class="condition-card-meta">
          <span>${count} 筆相關紀錄</span>
          <span>${lastDate ? "最近更新 " + lastDate : ""}</span>
        </div>
      </div>`;
  }).join("")}</div>`;
  listEl.querySelectorAll(".condition-card").forEach(card => {
    card.addEventListener("click", () => { selectedConditionId = card.dataset.id; selectedConditionDate = null; renderConditionPage(); });
  });
}

function renderConditionDetailView(id) {
  const c = allConditions.find(x => x.id === id);
  if (!c) { selectedConditionId = null; renderConditionListView(); return; }
  $("#condition-list-view").style.display = "none";
  const el = $("#condition-detail-view");
  el.style.display = "";
  $("#condition-count-sub").textContent = `${PERSON_LABELS[c.person]}｜${c.name}`;

  const linkedRecords = allRecords.filter(r => r.conditionId === id).sort((a, b) => b.date.localeCompare(a.date));

  el.innerHTML = `
    <button class="ghost" id="condition-back-btn">← 返回病症列表</button>
    <div class="condition-detail-header" style="margin-top:10px;">
      <div class="condition-detail-title">
        <span class="person-pill ${c.person}">${PERSON_LABELS[c.person]}</span>
        ${escapeHtml(c.name)}
        <span class="status-pill ${c.status}">${c.status === "done" ? '<span class="check-mark">✓</span>' : ""}${STATUS_LABELS[c.status] || ""}</span>
      </div>
      <div class="condition-detail-actions">
        <button class="secondary" id="condition-edit-btn">編輯病症</button>
        <button class="secondary" id="condition-summary-btn">📋 整理給醫生看</button>
        <button class="primary" id="condition-add-record-btn">＋ 新增紀錄</button>
      </div>
    </div>

    <div class="condition-summary-box${c.summary ? "" : " empty"}">${c.summary ? escapeHtml(c.summary) : "尚未填寫整體說明，點「編輯病症」補上。"}</div>

    <div class="condition-section-title">相關病程時間軸（共 ${linkedRecords.length} 筆）</div>
    <div id="condition-linked-records">${linkedRecords.length ? "" : `<div class="empty-state" style="padding:24px;"><p>還沒有連結任何紀錄，可以「＋新增紀錄」或在下方把既有紀錄掛進來</p></div>`}</div>

    ${linkedRecords.length ? `
    <details class="link-panel" id="move-panel" style="margin-bottom:18px;">
      <summary style="cursor:pointer; font-weight:800; font-size:14px;">🔀 整理歸屬：把紀錄移到其他病症／合併病症</summary>
      <div class="field-hint" style="margin:8px 0;">勾選要移動的紀錄（全選就等於把整個病症合併過去），選好目標病症後按「移動」。</div>
      <div id="move-record-list"></div>
      <div style="margin-top:10px; display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
        <button class="secondary" id="move-all-btn" type="button">全選 / 全不選</button>
        <span class="field-hint" style="margin:0;">移到</span>
        <select id="move-target"></select>
        <button class="primary" id="move-btn" type="button">移動</button>
      </div>
      <label class="field-hint" style="margin-top:8px; display:flex; gap:6px; align-items:center;">
        <input type="checkbox" id="move-delete-empty" checked /> 移完後若此病症已沒有任何紀錄，一併刪除此病症
      </label>
    </details>` : ""}

    <div class="condition-section-title">掛入既有紀錄</div>
    <div class="link-panel">
      <input type="text" class="link-panel-search" id="link-search-input" placeholder="搜尋尚未歸屬病症的紀錄…" />
      <div id="link-record-list"></div>
      <div style="margin-top:10px; display:flex; justify-content:flex-end;">
        <button class="primary" id="link-records-btn">加入此病症</button>
      </div>
    </div>
  `;

  if (linkedRecords.length) {
    renderHorizontalTimeline(
      $("#condition-linked-records"), linkedRecords,
      () => selectedConditionDate, (v) => { selectedConditionDate = v; },
      () => renderConditionDetailView(id)
    );
  }
  $("#condition-back-btn").addEventListener("click", () => { selectedConditionId = null; renderConditionPage(); });
  $("#condition-edit-btn").addEventListener("click", () => openConditionModal(id));
  $("#condition-summary-btn").addEventListener("click", () => openDoctorSummary(id));
  $("#condition-add-record-btn").addEventListener("click", () => openAddModal(id));

  renderLinkPanel(c);
  if (linkedRecords.length) renderMovePanel(c, linkedRecords);
}

// ---- 整理歸屬面板：批次把紀錄移到其他病症（或解除歸屬）；全選即為合併病症 ----
function renderMovePanel(condition, linkedRecords) {
  const listEl = $("#move-record-list");
  const targetEl = $("#move-target");
  const others = allConditions.filter(c => c.person === condition.person && c.id !== condition.id);
  targetEl.innerHTML = others.map(c => `<option value="${c.id}">${escapeHtml(c.name)}</option>`).join("")
    + `<option value="__none__">（解除歸屬，回到未歸屬）</option>`;
  listEl.innerHTML = linkedRecords.map(r => `
    <div class="link-record-row">
      <input type="checkbox" class="move-record-check" data-id="${r.id}" />
      <span class="lr-title">${escapeHtml(r.title || "")}</span>
      <span class="lr-date">${r.date}</span>
    </div>`).join("");

  $("#move-all-btn").addEventListener("click", () => {
    const boxes = [...listEl.querySelectorAll(".move-record-check")];
    const allOn = boxes.every(b => b.checked);
    boxes.forEach(b => { b.checked = !allOn; });
  });

  $("#move-btn").addEventListener("click", async () => {
    const ids = [...listEl.querySelectorAll(".move-record-check:checked")].map(b => b.dataset.id);
    if (!ids.length) { toast("請先勾選要移動的紀錄"); return; }
    const targetId = targetEl.value;
    const toNone = targetId === "__none__";
    const target = toNone ? null : allConditions.find(c => c.id === targetId);
    if (!toNone && !target) { toast("找不到目標病症"); return; }
    const targetLabel = toNone ? "未歸屬" : `「${target.name}」`;
    const willEmpty = ids.length === linkedRecords.length;
    const delEmpty = $("#move-delete-empty").checked && willEmpty;
    const msg = `確定將 ${ids.length} 筆紀錄從「${condition.name}」移到${targetLabel}嗎？` + (delEmpty ? `\n\n移完後「${condition.name}」將沒有紀錄，並會一併刪除。` : "");
    if (!confirm(msg)) return;
    $("#move-btn").disabled = true;
    try {
      await Promise.all(ids.map(rid => updateDoc(doc(db, appConfig.recordsCollection, rid), { conditionId: toNone ? null : targetId })));
      if (!toNone) await updateDoc(doc(db, appConfig.conditionsCollection, targetId), { updatedAt: serverTimestamp() });
      if (delEmpty) {
        await deleteDoc(doc(db, appConfig.conditionsCollection, condition.id));
        selectedConditionId = null;
        selectedConditionDate = null;
        toast(`已移動 ${ids.length} 筆到${targetLabel}，並刪除「${condition.name}」`);
        renderConditionPage();
      } else {
        await updateDoc(doc(db, appConfig.conditionsCollection, condition.id), { updatedAt: serverTimestamp() });
        toast(`已移動 ${ids.length} 筆到${targetLabel}`);
      }
    } catch (err) {
      console.error(err);
      toast("移動失敗，請稍後再試");
    }
    $("#move-btn") && ($("#move-btn").disabled = false);
  });
}

// ---- 掛入既有紀錄面板 ----
function renderLinkPanel(condition) {
  const searchInput = $("#link-search-input");
  const listEl = $("#link-record-list");

  function draw() {
    const term = (searchInput.value || "").trim().toLowerCase();
    let candidates = allRecords.filter(r => (r.person || "other") === condition.person && !r.conditionId);
    if (term) {
      candidates = candidates.filter(r => [r.title, r.description, (r.tags || []).join(" ")].join(" ").toLowerCase().includes(term));
    }
    // 標題含病症名稱的排在最前面，作為建議
    candidates.sort((a, b) => {
      const aMatch = deriveConditionKey(a).includes(condition.name) || (a.title || "").includes(condition.name);
      const bMatch = deriveConditionKey(b).includes(condition.name) || (b.title || "").includes(condition.name);
      if (aMatch !== bMatch) return aMatch ? -1 : 1;
      return b.date.localeCompare(a.date);
    });
    candidates = candidates.slice(0, 60); // 避免一次渲染過多

    if (!candidates.length) {
      listEl.innerHTML = `<div class="field-hint" style="padding:8px 4px;">${term ? "沒有符合搜尋的未歸屬紀錄" : "目前沒有尚未歸屬病症的紀錄"}</div>`;
      return;
    }
    listEl.innerHTML = candidates.map(r => {
      const suggested = deriveConditionKey(r).includes(condition.name) || (r.title || "").includes(condition.name);
      return `<div class="link-record-row">
        <input type="checkbox" class="link-record-check" data-id="${r.id}" ${suggested ? "checked" : ""}/>
        <span class="lr-title">${escapeHtml(r.title || "")}${suggested ? ' <span class="tag-pill" style="background:var(--status-tracking-bg);color:var(--status-tracking);">建議</span>' : ""}</span>
        <span class="lr-date">${r.date}</span>
      </div>`;
    }).join("");
  }

  draw();
  searchInput.addEventListener("input", draw);

  $("#link-records-btn").addEventListener("click", async () => {
    const checked = [...listEl.querySelectorAll(".link-record-check:checked")].map(cb => cb.dataset.id);
    if (!checked.length) { toast("請先勾選要加入的紀錄"); return; }
    try {
      await Promise.all(checked.map(id => updateDoc(doc(db, appConfig.recordsCollection, id), { conditionId: condition.id })));
      await updateDoc(doc(db, appConfig.conditionsCollection, condition.id), { updatedAt: serverTimestamp() });
      toast(`已將 ${checked.length} 筆紀錄加入「${condition.name}」`);
    } catch (err) {
      console.error(err);
      toast("加入失敗，請稍後再試");
    }
  });
}

// ---- 依主診斷自動建立病症（匯入頁）----
// 把「尚未歸屬病症」且有主診斷的紀錄，依簡化後的常用語分組；
// 出現次數達門檻的組別才列出，可勾選後一次建立病症並掛入紀錄。
let acGroups = [];
const acSelected = new Set();

// 找已存在的同人病症：名稱完全相同優先；其次名稱互相包含（例如病症「高血脂、高血壓」可接住「高血壓」）。
function findExistingConditionForLabel(person, label) {
  const mine = allConditions.filter(c => c.person === person);
  const exact = mine.find(c => c.name === label);
  if (exact) return exact;
  if (label.length < 2) return null;
  return mine.find(c => c.name.length >= 2 && (c.name.includes(label) || label.includes(c.name))) || null;
}

function analyzeAutoConditions() {
  const person = $("#ac-person").value;
  const minCount = Math.max(1, Number($("#ac-min").value) || 2);
  const buckets = new Map();
  allRecords.forEach(r => {
    if ((r.person || "other") !== person || r.conditionId) return;
    const diag = r.meta && r.meta.mainDiagnosis;
    if (!diag) return;
    const label = simplifyDiagnosis(diag);
    if (!label) return;
    if (!buckets.has(label)) buckets.set(label, []);
    buckets.get(label).push(r);
  });
  acGroups = [...buckets.entries()]
    .filter(([, recs]) => recs.length >= minCount)
    .map(([label, recs]) => {
      const dates = recs.map(r => r.date).sort();
      return { label, records: recs, first: dates[0], last: dates[dates.length - 1], existing: findExistingConditionForLabel(person, label) };
    })
    .sort((a, b) => b.records.length - a.records.length);
  acSelected.clear();
  acGroups.forEach(g => acSelected.add(g.label));
  const skipped = [...buckets.values()].filter(recs => recs.length < minCount).length;
  const noDiag = allRecords.filter(r => (r.person || "other") === person && !r.conditionId && !(r.meta && r.meta.mainDiagnosis)).length;
  $("#ac-result").style.display = "block";
  $("#ac-desc").textContent = acGroups.length
    ? `找到 ${acGroups.length} 組可建立的病症（未歸屬且有主診斷的紀錄）。另有 ${skipped} 組出現次數不足、${noDiag} 筆沒有主診斷（例如檢驗、影像），維持留在時間軸。`
    : `沒有符合條件的分組。出現次數不足的有 ${skipped} 組、沒有主診斷的有 ${noDiag} 筆；可以把「至少出現」調成 1 次再分析。`;
  renderAutoConditionList();
}

function renderAutoConditionList() {
  $("#ac-list").innerHTML = acGroups.length ? acGroups.map(g => `
    <label class="conv-row">
      <input type="checkbox" class="ac-check" data-label="${escapeHtml(g.label)}" ${acSelected.has(g.label) ? "checked" : ""}/>
      <div class="conv-main">
        <div class="conv-title">${escapeHtml(g.label)}</div>
        <div class="conv-meta">${g.records.length} 筆 ｜ ${g.first}${g.first === g.last ? "" : " ～ " + g.last} ｜ ${g.existing ? `將掛入既有病症「${escapeHtml(g.existing.name)}」` : "將新建病症"}</div>
      </div>
    </label>`).join("") : `<div class="conv-empty">沒有符合的分組</div>`;
  $("#ac-list").querySelectorAll(".ac-check").forEach(cb => cb.addEventListener("change", () => {
    if (cb.checked) acSelected.add(cb.dataset.label); else acSelected.delete(cb.dataset.label);
  }));
}

$("#ac-analyze-btn").addEventListener("click", analyzeAutoConditions);
$("#ac-all-btn").addEventListener("click", () => {
  const allOn = acGroups.every(g => acSelected.has(g.label));
  acGroups.forEach(g => { if (allOn) acSelected.delete(g.label); else acSelected.add(g.label); });
  renderAutoConditionList();
});

$("#ac-create-btn").addEventListener("click", async () => {
  const person = $("#ac-person").value;
  const chosen = acGroups.filter(g => acSelected.has(g.label));
  if (!chosen.length) { toast("請先勾選要建立的病症"); return; }
  const btn = $("#ac-create-btn");
  btn.disabled = true;
  let created = 0, linked = 0, failed = 0;
  for (const g of chosen) {
    try {
      let condId = g.existing ? g.existing.id : null;
      if (!condId) {
        const { text: safeName } = redact(g.label);
        const newDoc = await addDoc(collection(db, appConfig.conditionsCollection), {
          name: safeName, person, status: "tracking", summary: "",
          createdAt: serverTimestamp(), updatedAt: serverTimestamp()
        });
        condId = newDoc.id;
        created++;
      } else {
        await updateDoc(doc(db, appConfig.conditionsCollection, condId), { updatedAt: serverTimestamp() });
      }
      await Promise.all(g.records.map(r => updateDoc(doc(db, appConfig.recordsCollection, r.id), { conditionId: condId })));
      linked += g.records.length;
    } catch (err) {
      console.error(err);
      failed++;
    }
  }
  btn.disabled = false;
  toast(`已建立 ${created} 個病症，掛入 ${linked} 筆紀錄${failed ? `；${failed} 組失敗，請重試` : ""}`);
  $("#ac-result").style.display = "none";
  acGroups = [];
  acSelected.clear();
});

// ---- 病症 person 切換 + 新增按鈕 ----
$$("#condition-person-toggle button").forEach(b => b.addEventListener("click", () => {
  $$("#condition-person-toggle button").forEach(x => x.classList.remove("active"));
  b.classList.add("active");
  conditionPersonFilter = b.dataset.person;
  selectedConditionId = null;
  renderConditionPage();
}));
$("#add-condition-btn").addEventListener("click", () => openConditionModal(null));

// ---- 病症新增/編輯 modal ----
let editingConditionId = null;
let cfPerson = "mother";
let cfStatus = "tracking";

function openConditionModal(id) {
  editingConditionId = id;
  const c = id ? allConditions.find(x => x.id === id) : null;
  cfPerson = c ? c.person : conditionPersonFilter;
  cfStatus = c ? c.status : "tracking";
  $("#condition-modal-title").textContent = c ? "編輯病症" : "新增病症";
  $("#condition-delete-btn").style.display = c ? "inline-block" : "none";
  $("#cf-name").value = c ? c.name : "";
  $("#cf-summary").value = c ? (c.summary || "") : "";
  syncCfPersonButtons();
  syncCfStatusButtons();
  $("#condition-modal").classList.add("active");
}
function closeConditionModal() { $("#condition-modal").classList.remove("active"); }
function syncCfPersonButtons() { $$("#cf-person button").forEach(b => b.classList.toggle("active", b.dataset.person === cfPerson)); }
function syncCfStatusButtons() { $$("#cf-status button").forEach(b => b.classList.toggle("active", b.dataset.status === cfStatus)); }
$$("#cf-person button").forEach(b => b.addEventListener("click", () => { cfPerson = b.dataset.person; syncCfPersonButtons(); }));
$$("#cf-status button").forEach(b => b.addEventListener("click", () => { cfStatus = b.dataset.status; syncCfStatusButtons(); }));
$("#condition-modal-close-btn").addEventListener("click", closeConditionModal);
$("#condition-cancel-btn").addEventListener("click", closeConditionModal);

$("#condition-save-btn").addEventListener("click", async () => {
  const name = $("#cf-name").value.trim();
  if (!name) { toast("請輸入病症名稱"); return; }
  const { text: safeName } = redact(name);
  const { text: safeSummary, hits } = redact($("#cf-summary").value.trim());
  const payload = { name: safeName, person: cfPerson, status: cfStatus, summary: safeSummary, updatedAt: serverTimestamp() };
  try {
    if (editingConditionId) {
      await updateDoc(doc(db, appConfig.conditionsCollection, editingConditionId), payload);
    } else {
      payload.createdAt = serverTimestamp();
      const newDoc = await addDoc(collection(db, appConfig.conditionsCollection), payload);
      selectedConditionId = newDoc.id;
      selectedConditionDate = null;
      conditionPersonFilter = cfPerson;
    }
    if (hits > 0) toast(`已儲存（偵測到 ${hits} 處疑似敏感資料已自動遮蔽）`);
    else toast("已儲存");
    closeConditionModal();
    renderConditionPage();
  } catch (err) {
    console.error(err);
    toast("儲存失敗");
  }
});

$("#condition-delete-btn").addEventListener("click", async () => {
  if (!editingConditionId) return;
  if (!confirm("確定要刪除這個病症嗎？底下連結的紀錄不會被刪除，但會變成不歸屬任何病症。")) return;
  try {
    const snap = await getDocs(query(collection(db, appConfig.recordsCollection), where("conditionId", "==", editingConditionId)));
    await Promise.all(snap.docs.map(d => updateDoc(doc(db, appConfig.recordsCollection, d.id), { conditionId: null })));
    await deleteDoc(doc(db, appConfig.conditionsCollection, editingConditionId));
    toast("已刪除病症");
    closeConditionModal();
    selectedConditionId = null;
    renderConditionPage();
  } catch (err) {
    console.error(err);
    toast("刪除失敗");
  }
});

// ---- 整理給醫生看 ----
// 「整理給醫生看」的摘要是給人快速看病程用的，健保匯入時附加的系統提示
// （英文殘留警語、多段報告合併提示）對醫生來說是雜訊，這裡把它們濾掉再組摘要文字。
function stripImportNotices(text) {
  if (!text) return text;
  let s = text;
  const patterns = [
    /^⚠️\s*部分內容為英文原文，系統未能自動對照翻譯，建議自行確認或詢問醫師。\s*\n+/,
    /^（此檢查在健保資料中有\s*\d+\s*段報告內容，已合併呈現）\s*\n+/
  ];
  let changed = true;
  while (changed) {
    changed = false;
    for (const p of patterns) {
      if (p.test(s)) { s = s.replace(p, ""); changed = true; }
    }
  }
  return s;
}

function openDoctorSummary(conditionId) {
  const c = allConditions.find(x => x.id === conditionId);
  if (!c) return;
  const linked = allRecords.filter(r => r.conditionId === conditionId).sort((a, b) => a.date.localeCompare(b.date));
  const lines = [];
  lines.push(`【病症】${c.name}（${PERSON_LABELS[c.person]}）`);
  lines.push(`【目前狀態】${STATUS_LABELS[c.status] || ""}`);
  if (c.summary) lines.push(`【整體說明】${c.summary}`);
  if (linked.length) {
    lines.push(`【最早紀錄】${linked[0].date}`);
    lines.push(`【最近一次】${linked[linked.length - 1].date}`);
    lines.push("");
    lines.push("【病程時間軸】");
    linked.forEach((r, i) => {
      if (i > 0) lines.push(""); // 每次病程日期之間空一行，避免整段文字連在一起
      lines.push(`・${r.date}　${r.title}`);
      if (r.description) lines.push(`　${stripImportNotices(r.description).replace(/\n/g, " ").slice(0, 200)}`);
    });
    const meds = linked.filter(r => r.category === "med");
    if (meds.length) {
      lines.push("");
      lines.push("【曾用藥物】");
      meds.forEach(r => lines.push(`・${r.date}　${r.title}`));
    }
  } else {
    lines.push("");
    lines.push("（目前尚無連結的病程紀錄）");
  }
  const text = lines.join("\n");
  $("#doctor-summary-text").textContent = text;
  $("#doctor-summary-modal").dataset.text = text;
  $("#doctor-summary-modal").classList.add("active");
}
function closeDoctorSummary() { $("#doctor-summary-modal").classList.remove("active"); }
$("#doctor-summary-close-btn").addEventListener("click", closeDoctorSummary);
$("#doctor-summary-close-btn2").addEventListener("click", closeDoctorSummary);
$("#doctor-summary-copy-btn").addEventListener("click", async () => {
  const text = $("#doctor-summary-modal").dataset.text || "";
  try {
    await navigator.clipboard.writeText(text);
    toast("已複製到剪貼簿");
  } catch (err) {
    console.error(err);
    toast("複製失敗，請手動選取文字複製");
  }
});


// ============================================================================
// GPT import
// ============================================================================
let draftEntries = [];

function guessCategory(text) {
  for (const cat of Object.keys(KEYWORDS)) {
    if (KEYWORDS[cat].some(kw => text.includes(kw))) return cat;
  }
  return "symptom"; // 備註分類已停用，找不到關鍵字時歸類為症狀
}

function guessDate(text, fallbackDate) {
  let m = text.match(/(\d{4})[-/](\d{1,2})[-/](\d{1,2})/);
  if (m) return `${m[1]}-${String(m[2]).padStart(2, "0")}-${String(m[3]).padStart(2, "0")}`;
  m = text.match(/(\d{1,2})[-/](\d{1,2})/);
  if (m && fallbackDate) {
    const y = fallbackDate.slice(0, 4);
    return `${y}-${String(m[1]).padStart(2, "0")}-${String(m[2]).padStart(2, "0")}`;
  }
  if (text.includes("今天")) return fallbackDate || todayStr();
  if (text.includes("昨天") && fallbackDate) {
    const d = new Date(fallbackDate); d.setDate(d.getDate() - 1);
    return d.toISOString().slice(0, 10);
  }
  return fallbackDate || todayStr();
}

// ---- ChatGPT conversations.json：先解析成「對話清單」，讓使用者勾選要匯入哪些對話 ----
function localDateStr(ts) {
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}
function localTimeStr(ts) {
  const d = new Date(ts * 1000);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}
function hasHealthKeyword(text) {
  return Object.keys(KEYWORDS).some(cat => KEYWORDS[cat].some(kw => text.includes(kw)));
}

// 回傳 [{ id, title, firstTs, lastTs, exchanges: [{ id, ts, question, replies[] }], hitCount }]
// 沿著 current_node 往上走，只取使用者實際看到的那條對話線（排除「重新產生回答」「編輯提問」留下的舊分支），
// 避免同一個問題因為被重新產生而重複匯入。一個「問答」= 一次提問 + 緊接著的所有 AI 回覆。
function extractChatGptConversations(json) {
  const list = Array.isArray(json) ? json : [json];
  const out = [];
  list.forEach((conv, ci) => {
    if (!conv || !conv.mapping) return;
    const mapping = conv.mapping;
    let nodes = [];
    if (conv.current_node && mapping[conv.current_node]) {
      let id = conv.current_node;
      const seen = new Set();
      while (id && mapping[id] && !seen.has(id)) { seen.add(id); nodes.push(mapping[id]); id = mapping[id].parent; }
      nodes.reverse();
    } else {
      nodes = Object.values(mapping).filter(n => n.message).sort((a, b) => (a.message.create_time || 0) - (b.message.create_time || 0));
    }
    const fallbackTs = conv.create_time || conv.update_time || null;
    const exchanges = [];
    nodes.forEach(node => {
      const msg = node.message;
      if (!msg || !msg.content || !Array.isArray(msg.content.parts)) return;
      if (msg.metadata && msg.metadata.is_visually_hidden_from_conversation) return;
      const role = msg.author && msg.author.role;
      if (role !== "user" && role !== "assistant") return;
      const text = msg.content.parts.filter(p => typeof p === "string").join("\n").trim();
      if (!text) return;
      if (role === "user") {
        exchanges.push({ id: msg.id || node.id, ts: msg.create_time || fallbackTs, question: text, replies: [] });
      } else if (exchanges.length) {
        exchanges[exchanges.length - 1].replies.push(text);
      }
    });
    if (!exchanges.length) return;
    const tsList = exchanges.map(e => e.ts).filter(Boolean);
    out.push({
      id: conv.conversation_id || conv.id || `conv${ci}`,
      title: (conv.title || "").trim() || "（未命名對話）",
      firstTs: tsList.length ? Math.min(...tsList) : null,
      lastTs: tsList.length ? Math.max(...tsList) : null,
      exchanges,
      hitCount: exchanges.filter(e => hasHealthKeyword(e.question)).length
    });
  });
  out.sort((a, b) => (b.lastTs || 0) - (a.lastTs || 0));
  return out;
}

let gptConversations = [];
const gptSelectedConvIds = new Set();

function openConversationPicker(convs) {
  gptConversations = convs;
  gptSelectedConvIds.clear();
  draftEntries = [];
  $("#import-summary").style.display = "none";
  $("#gpt-conv-search").value = "";
  $("#gpt-conv-person").innerHTML = SELECTABLE_PERSONS.map(p => `<option value="${p}">${PERSON_LABELS[p]}</option>`).join("");
  $("#gpt-conv-picker").style.display = "block";
  renderConversationList();
}

function convDateRange(c) {
  if (!c.firstTs) return "日期不明";
  const a = localDateStr(c.firstTs), b = localDateStr(c.lastTs);
  return a === b ? a : `${a} ～ ${b}`;
}

function visibleConversations() {
  const q = $("#gpt-conv-search").value.trim().toLowerCase();
  return q ? gptConversations.filter(c => c.title.toLowerCase().includes(q)) : gptConversations;
}

function renderConversationList() {
  const shown = visibleConversations();
  $("#gpt-conv-desc").textContent = `共 ${gptConversations.length} 個對話，目前顯示 ${shown.length} 個，已勾選 ${gptSelectedConvIds.size} 個。請依標題與日期區間勾選要匯入的對話（排序：最近有對話的在上）。`;
  $("#gpt-conv-list").innerHTML = shown.length ? shown.map(c => `
    <label class="conv-row">
      <input type="checkbox" class="conv-check" data-id="${escapeHtml(c.id)}" ${gptSelectedConvIds.has(c.id) ? "checked" : ""}/>
      <div class="conv-main">
        <div class="conv-title">${escapeHtml(c.title)}</div>
        <div class="conv-meta">${convDateRange(c)} ｜ ${c.exchanges.length} 組問答 ｜ 含健康關鍵字 ${c.hitCount} 組</div>
      </div>
    </label>`).join("") : `<div class="conv-empty">沒有符合的對話</div>`;
  $("#gpt-conv-list").querySelectorAll(".conv-check").forEach(cb => cb.addEventListener("change", () => {
    if (cb.checked) gptSelectedConvIds.add(cb.dataset.id); else gptSelectedConvIds.delete(cb.dataset.id);
    $("#gpt-conv-desc").textContent = `共 ${gptConversations.length} 個對話，目前顯示 ${visibleConversations().length} 個，已勾選 ${gptSelectedConvIds.size} 個。請依標題與日期區間勾選要匯入的對話（排序：最近有對話的在上）。`;
  }));
}

$("#gpt-conv-search").addEventListener("input", renderConversationList);
$("#gpt-conv-all-btn").addEventListener("click", () => {
  const shown = visibleConversations();
  const allOn = shown.every(c => gptSelectedConvIds.has(c.id));
  shown.forEach(c => { if (allOn) gptSelectedConvIds.delete(c.id); else gptSelectedConvIds.add(c.id); });
  renderConversationList();
});

// 每一組問答 → 一張候選卡片；AI 回覆完整保留。sourceKey 用「對話 ID + 提問訊息 ID」，重複匯入時可辨識。
function buildDraftsFromConversations(convs, person) {
  const drafts = [];
  convs.forEach(conv => conv.exchanges.forEach(ex => {
    const fullText = ex.replies.length ? `${ex.question}\n\n（AI 回覆參考）\n${ex.replies.join("\n\n")}` : ex.question;
    const { text: safeText, hits } = redact(fullText);
    const { text: safeTitle } = redact(ex.question.slice(0, 24).replace(/\n/g, " "));
    drafts.push({
      date: ex.ts ? localDateStr(ex.ts) : todayStr(), time: ex.ts ? localTimeStr(ex.ts) : "",
      category: guessCategory(ex.question), status: "tracking", person,
      title: safeTitle, description: safeText, tags: [], hits, include: true,
      source: "gpt-import", sourceKey: `gpt:${conv.id}:${ex.id}`, convTitle: conv.title
    });
  }));
  drafts.sort((a, b) => (a.date + (a.time || "")).localeCompare(b.date + (b.time || "")));
  return drafts;
}

$("#gpt-conv-build-btn").addEventListener("click", async () => {
  const chosen = gptConversations.filter(c => gptSelectedConvIds.has(c.id));
  if (!chosen.length) { toast("請先勾選至少一個對話"); return; }
  const drafts = buildDraftsFromConversations(chosen, $("#gpt-conv-person").value);
  const existingKeys = await fetchExistingGptSourceKeys();
  drafts.forEach(d => { if (existingKeys.has(d.sourceKey)) { d.duplicate = true; d.include = false; } });
  draftEntries = drafts;
  renderDraftList();
  $("#import-summary").scrollIntoView({ behavior: "smooth", block: "start" });
});

function buildDraftsFromPlainText(text) {
  const blocks = text.split(/\n\s*\n/).map(b => b.trim()).filter(Boolean);
  const fallbackDate = todayStr();
  return blocks.map(block => {
    const category = guessCategory(block);
    const date = guessDate(block, fallbackDate);
    const { text: safeText, hits } = redact(block);
    return {
      date, category, status: "tracking", person: "other",
      title: block.slice(0, 24).replace(/\n/g, " "),
      description: safeText,
      tags: [],
      hits,
      include: true
    };
  });
}

// 將 "2026-04-01"／"2026-04"／"2026" 統一補成完整日期，並標記是否為概略日期
function normalizeApproxDate(raw) {
  if (!raw) return { date: todayStr(), approx: true };
  const s = String(raw).trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return { date: s, approx: false };
  if (/^\d{4}-\d{2}$/.test(s)) return { date: `${s}-01`, approx: true };
  if (/^\d{4}$/.test(s)) return { date: `${s}-01-01`, approx: true };
  return { date: guessDate(s, todayStr()), approx: true };
}

// 偵測是否為「依家人分類」的結構化健康 JSON（例如 { people: { mother: {...}, father: {...} } }）
function looksLikeStructuredHealthJson(json) {
  return !!(json && typeof json === "object" && json.people && typeof json.people === "object");
}

function mapStructuredStatus(status) {
  const map = { completed: "done", follow_up: "tracking", observation: "tracking", pending: "active" };
  return map[status] || "tracking";
}

// 將結構化的個人時間軸（symptoms/medical_findings/treatment/...）組成可讀描述
function buildStructuredDescription(entry, approxDate) {
  const parts = [];
  const pushList = (label, arr) => {
    if (Array.isArray(arr) && arr.length) parts.push(`【${label}】\n` + arr.map(s => `・${s}`).join("\n"));
  };
  pushList("症狀", entry.symptoms);
  pushList("檢查/診斷", entry.medical_findings);
  pushList("治療方式", entry.treatment);
  if (Array.isArray(entry.options) && entry.options.length) {
    pushList("方案選項", entry.options.map(o => `${o.type || ""}${o.note ? "：" + o.note : ""}`));
  }
  pushList("相關病史", entry.history);
  pushList("AI 分析參考（僅供參考，非診斷）", entry.gpt_analysis);
  pushList("建議", entry.recommendation);
  pushList("日常照護", entry.daily_care);
  pushList("摘要", entry.summary);
  pushList("補充說明", entry.gpt_summary);
  if (approxDate) parts.unshift("（原始日期僅精確到月／年，請確認並視需要調整）");
  return parts.join("\n\n");
}

function buildDraftsFromStructuredJson(json) {
  const drafts = [];
  Object.entries(json.people).forEach(([personKey, personData]) => {
    const person = PERSON_LABELS[personKey] ? personKey : "other";
    const timeline = Array.isArray(personData.timeline) ? personData.timeline : [];
    timeline.forEach(entry => {
      const { date, approx } = normalizeApproxDate(entry.date);
      const combinedText = [entry.title, entry.category, ...(entry.symptoms || []), ...(entry.treatment || []), ...(entry.medical_findings || [])].join(" ");
      const category = guessCategory(combinedText);
      const status = mapStructuredStatus(entry.status);
      const description = buildStructuredDescription(entry, approx);
      const { text: safeDesc, hits } = redact(description);
      const tags = entry.category ? [entry.category] : [];
      drafts.push({
        date, category, status, person,
        title: (entry.title || entry.category || "健康紀錄").slice(0, 30),
        description: safeDesc, tags, hits, include: true
      });
    });
  });
  return drafts;
}

// 常見英文報告全文對照（來自實際健保報告樣本，逐句人工核對翻譯）。
// 找到完全比對時會在原文後方附加中文參考翻譯，找不到的英文內容會保留原文並標註提醒。
const NHI_REPORT_TRANSLATIONS = [
  { en: "Purpose for Endoscopy : Ana mass", zh: "檢查目的：肛門腫塊" },
  { en: "Pre-medication : IV Conscious sedation by anesthesiologist; Fucon 20mg i.m.", zh: "術前用藥：由麻醉科醫師執行靜脈鎮靜；肌肉注射 Fucon 20mg" },
  { en: "Colonoscopic Findings : Up to 80cm from anal verge (to the cecum) showed: -Colon preparation regimen: BK -Colon preparation quality: BPPS 8 -Time from anus to cecum: 4 minutes 20 seconds. -Ileocecal valve: essentially normal. -Internal and external hemorrhoid.", zh: "大腸鏡檢查所見：內視鏡由肛門口深入約80公分（達盲腸），腸道清潔藥物：BK方案；腸道清潔品質：BPPS評分8分；由肛門至盲腸所需時間：4分20秒；迴盲瓣：大致正常；內痔合併外痔。" },
  { en: "Endoscopic diagnosis : Hemorrhoids, mixed", zh: "內視鏡診斷：混合痔（內外痔）" },
  { en: "Advice : Follow up", zh: "建議：門診追蹤" },
  { en: "Film of regular chest:P-A upright. There is tortuous of the aorta noted.The heart and mediastinum revealed essential negative.Evidence of exaggeration and coarse of lung markings over both lungs are seen.The bony thoracic cage and both hemidiaphragm are essential intact. Impression:There are tortuous of the aorta and exaggeration, coarse of lung markings over both lungs noted.",
    zh: "一般胸部X光（後前站立位）：主動脈可見迂曲；心臟及縱膈腔大致正常；雙側肺紋理增加且變粗；胸廓骨骼及雙側橫膈大致完整。診斷印象：主動脈迂曲，雙側肺紋理增加且變粗。" },
  { en: "Film of the ches:Left lateral view. Impression:Tortuous of aorta and exaggeration markings over lung fields are showed.",
    zh: "胸部X光（左側面）：診斷印象：主動脈迂曲，肺野紋理增加。" },
  { en: "C-T scan of brain,chest and abdomen,without enhancement revealed: The heart and mediastineal great vessels are essential negative.Prominent,coarse of bronchovascular markings over both lungs, evidence of bronchiectasis over left upper and focal pleural thickness over both lower,a granuloma over right middle are showed. There were no evidence of mediastineal LAP. The liver,spleen,pancreas and both kidneys are essential negative but hepatic cysts. The gallbladder is normal visualized without opaque stones. No significant abnormal findings of the visualized bowel loops or evidece of ascites,retroperitoneal lymph adenopathies were demonstrated. Old compression fracture of T12 and post-op with hysterectomy are showed. Impression:Chronic inflammatory process over both lungs,bronchiectasis over left upper and pleural thickness over left lower. Focal pleural thickness with granuloma over right middle. Hpatic cysts,old compressio fracture of T12 ad post hysterectomy.",
    zh: "腦部、胸部及腹部電腦斷層（未打顯影劑）：心臟及縱膈腔大血管大致正常；雙側肺支氣管血管紋理明顯增粗，左上肺可見支氣管擴張，雙下肺局部胸膜增厚，右中肺可見一處肉芽腫；未見縱膈腔淋巴腫大證據；肝、脾、胰臟及雙腎大致正常，但肝臟有囊腫；膽囊型態正常，未見顯影結石；腸道未見明顯異常，亦無腹水或後腹腔淋巴腫大證據；可見第12胸椎陳舊性壓迫性骨折，及子宮切除手術後改變。診斷印象：雙側肺部慢性發炎反應，左上肺支氣管擴張及左下肺胸膜增厚；右中肺局部胸膜增厚合併肉芽腫；肝囊腫；第12胸椎陳舊性壓迫性骨折；子宮切除術後狀態。" },
  { en: "CT scan of the chest without contrast enhancement shows: 1. Bronchiectases and subsegmental atelectases in LUL LLL and RML. 2. Multiple small (＜0.4cm) subpleural peribronchial and centrilobular nodules in both lungs. 3. Small mediastinal lymph nodes. 4. No pleural effusion. 5. Multiple calcified nodules in left neck. 6. Cysts in liver. No adrenal mass. 7. Old compression fracture at T11.",
    zh: "胸部電腦斷層（未打顯影劑）：1. 左上肺、左下肺及右中肺可見支氣管擴張及部分肺葉塌陷（肺不張）。2. 雙側肺野可見多處小於0.4公分之胸膜下、支氣管周圍及小葉中心結節。3. 縱膈腔淋巴結稍大但未達異常標準。4. 無肋膜積液。5. 左頸部可見多處鈣化結節。6. 肝臟囊腫，無腎上腺腫塊。7. 第11胸椎陳舊性壓迫性骨折。" },
  { en: "CT scan of the chest without contrast enhancement shows: - Bronchiectases and subsegmental atelectases in LUL LLL and RML. - Multiple small (＜0.4cm) subpleural peribronchial and centrilobular nodules in both lungs. - Small mediastinal lymph nodes. - No pleural effusion. - Multiple calcified nodules in left neck. - Cysts in liver. No adrenal mass. - Old compression fracture at T11.",
    zh: "胸部電腦斷層（未打顯影劑）：支氣管擴張及部分肺葉塌陷（左上肺、左下肺、右中肺）；雙側肺野多處小於0.4公分之胸膜下／支氣管周圍／小葉中心結節；縱膈腔淋巴結稍大但未達異常；無肋膜積液；左頸部多處鈣化結節；肝臟囊腫，無腎上腺腫塊；第11胸椎陳舊性壓迫性骨折。" },
  { en: "Bronchiectases and subsegmental atelectases. Multiple tiny nodules in both lungs suggest follow up. Calcified nodules in left neck.",
    zh: "支氣管擴張及部分肺葉塌陷；雙側肺野多發小結節，建議追蹤；左頸部鈣化結節。" },
  { en: "＞ Clear bilateral costophrenic angle. ＞ Normal heart size. ＞ Clear bilateral lung field. ＞ Intact bony structure. Stationary soft tissue mass, with several nodular calcifications in it, at left side of the neck, is noted.",
    zh: "雙側肋膈角清晰；心臟大小正常；雙側肺野清晰；骨骼結構完整。左頸部可見穩定（無變化）之軟組織腫塊，內含多處結節狀鈣化。" },
  { en: "＞ Clear bilateral lung field.", zh: "雙側肺野清晰。" },
  { en: "Sinus rhythm……normal P axis, V-rate 50- 99 Abnormal R-wave progression, early transition……QRS area＞0 in V2 Repol abnrm suggests ischemia, diffuse leads……ST-T neg, ant/lat/inf Prolonged QT interval……QTc ＞500mS",
    zh: "竇性心律，P波軸正常，心室率50-99；R波遞增異常（過早轉位）；復極異常，提示瀰漫性導程缺血徵象（前壁/側壁/下壁ST-T波呈負向）；QT間期延長，校正後QTc大於500毫秒。" },
  { en: "Sinus rhythm……normal P axis, V-rate 50- 99 Borderline T wave abnormalities……T/QRS ratio ＜ 1/20 or flat T",
    zh: "竇性心律，P波軸正常，心室率50-99；臨界性T波異常（T波/QRS波比小於1/20或T波平坦）。" },
  { en: "Sinus rhythm……normal P axis, V-rate 50- 99", zh: "竇性心律，P波軸正常，心室率50-99。" },
  { en: "＞ Nodular shadow(s) at right lower lung field.", zh: "右下肺野可見結節狀陰影。" },
  { en: "Supine chest AP: ＞ Nodular shadow(s) at right lower lung field. ＞ The heart size is within normal limit.",
    zh: "平躺姿勢胸部X光（前後向）：右下肺野可見結節狀陰影；心臟大小正常範圍內。" },
  { en: "boggy turbinates, left nasal cavity and NP mild mucopus, left VPG, good VF movement",
    zh: "鼻甲黏膜水腫（鬆軟腫脹）；左側鼻腔及鼻咽部有輕微黏膿性分泌物；左側聲帶溝；聲帶活動良好。" },
  { en: "anoscopy:prominent internal hemorrhoids with erythematous change and thromboses at 3, 7, and 11 o`clock directions of anus FOBT:",
    zh: "肛門鏡檢查：可見明顯內痔，合併發紅及血栓變化，位於肛門3點、7點、11點方向。糞便潛血檢查（FOBT）：（未附結果）" },
  { en: "[ Indications ] Anal bleeding,Anal mass [ Findings ] Hemorrhoids： internal, at 3, 7, 11 o ’clock direction, (grade 3) prolapsed internal, at 7 o ’clock direction [ Remarks ] Grade III hemorrhoid",
    zh: "【檢查適應症】肛門出血、肛門腫塊。【檢查所見】痔瘡：內痔位於3、7、11點方向（第三度），7點方向內痔脫垂。【備註】第三度痔瘡。" },
  { en: "Chest X ray shows: ＞ Normal heart size and configuration. ＞ Aortic tortuosity and Calcified aortic knob. ＞ No widening of the mediastinum. ＞ No definite active lung lesion. ＞ Mild bilateral apical pleural thickening. ＞ Clear cardiophrenic angles, bilateral. ＞ Degenerative change of spine with spur formation. ＞ Nodular shadow(s) over left lower neck region, without significant interval change.",
    zh: "胸部X光顯示：心臟大小及形態正常；主動脈迂曲並主動脈弓鈣化；縱膈腔無增寬；未見明確活動性肺部病灶；雙側肺尖輕度肋膜增厚；雙側心膈角清晰；脊椎退化性改變並骨刺形成；左頸下方結節狀陰影，與先前比較無明顯變化。" },
  { en: "No significant active lung lesion. Please clinical correlation.", zh: "無明顯活動性肺部病灶，建議配合臨床評估。" },
  { en: "Endoscope: EC-760R-V/M/7C727K169 Medication: Hyoscine-N-Butylbromide (Buscopan) 10 mg IV Preparation method: H:Bowklean Preparation Time: Split dose Preparation Quality: Fair Insertion Level: Cecum Sedation: Yes AntiPlatelet: Nil Complication: 1:none [ Symptoms ] Bowel habit change [ Endoscopic Findings ] The colonoscope was inserted to the cecum. The colon prepare was fair with some watery stool over A to S colon, which may mask small lesion. A 0.3cm Isp polyp was noted at A-colon, s/p biopsy. Internal hemorrhoid was also found. [ Diagnosis ] Colorectal polyp,A-colon,s/p biopsy Internal hemorrhoids,Anus [ Comment ] pending for pathology report",
    zh: "內視鏡型號：EC-760R-V/M/7C727K169。用藥：Buscopan 10毫克靜脈注射。清腸藥物：Bowklean，分次服用，清潔品質尚可。內視鏡到達盲腸，鎮靜：有。【症狀】排便習慣改變。【內視鏡檢查所見】大腸鏡已深入至盲腸，腸道清潔尚可，升結腸至乙狀結腸間有些許水便，可能遮蔽小病灶；升結腸處發現一顆0.3公分無蒂型息肉，已切片；另發現內痔。【診斷】升結腸大腸息肉（已切片）；肛門內痔。【備註】病理報告結果待確認。" },
  { en: "The specimen submitted consists of a tissue fragment, measuring 0.3 x 0.2 x 0.1 cm in size, fixed in formalin. Grossly, it is white and soft. All for section. MICROSCOPIC 1. Histologic type: Tubular adenoma 2. Histologic features: Tubular proliferation of adenomatous glands 3. Low-grade dysplasia: Present 4. High-grade dysplasia or invasive carcinoma: Absent 5. Margin: Cannot be assessed",
    zh: "送檢檢體為一小塊組織，大小約0.3×0.2×0.1公分，經福馬林固定，肉眼呈白色、質地柔軟，全部取材製片。顯微鏡檢查：1. 組織型態：管狀腺瘤。2. 組織特徵：腺瘤性腺體呈管狀增生。3. 低度分化不良：有。4. 高度分化不良或侵襲性癌：無。5. 邊緣：無法評估。" }
];

// 常見報告段落標題（找不到整段對照時，至少翻譯常見標題方便閱讀）
const NHI_LABEL_GLOSSARY = [
  ["Purpose for Endoscopy", "檢查目的"], ["Endoscope", "內視鏡型號"], ["Medication", "用藥"],
  ["Pre-medication", "術前用藥"], ["Colonoscopic Findings", "大腸鏡檢查所見"],
  ["Endoscopic Findings", "內視鏡檢查所見"], ["Endoscopic diagnosis", "內視鏡診斷"], ["Diagnosis", "診斷"],
  ["Advice", "建議"], ["Findings", "檢查所見"], ["Impression", "診斷印象"], ["Indications", "適應症"],
  ["Remarks", "備註"], ["Comment", "備註"], ["Symptoms", "症狀"], ["Technician", "技術員"],
  ["Reported by", "報告醫師"], ["Sedation", "鎮靜"], ["Complication", "併發症"]
];

// 把「1. ... 2. ... 3. ...」這種列點式的報告內容，在每個項次前面加上換行，
// 逐項分行閱讀起來比較整齊，而不是擠成一整段。用零寬負向後顧排除「字母/數字＋數字」
// 這種編號（例如脊椎位置 T11、L4、0.4cm 的小數點）被誤判成列點項次。
function breakNumberedItems(text) {
  if (!text) return text;
  return text
    .replace(/(?<![A-Za-z0-9])([1-9]\d?)\.\s*(?=[A-Za-z\u4e00-\u9fff])/g, "\n$1. ")
    .replace(/\n{3,}/g, "\n\n")
    .replace(/^\n+/, "");
}

// 回傳 { text: 原文（附標題翻譯註記）, translation: 中文參考翻譯區塊, translated, hasResidualEnglish }
// 呼叫端負責把 translation 放在最上方、text（原文）接在後面 —— 不在這裡直接拼字串，
// 是因為敏感資料遮蔽 redact() 要分別套用在翻譯區塊跟原文區塊上。
function translateNhiReportText(text) {
  if (!text) return { text: "", translation: "", translated: false, hasResidualEnglish: false };
  let out = text;
  let residualCheck = text;
  const zhParts = [];
  NHI_REPORT_TRANSLATIONS.forEach(({ en, zh }) => {
    if (text.includes(en)) {
      zhParts.push(zh);
      residualCheck = residualCheck.split(en).join(""); // 已成功翻譯的段落從殘留英文檢查中移除
    }
  });
  NHI_LABEL_GLOSSARY.forEach(([en, zh]) => {
    const re = new RegExp(`\\b${en}\\b\\s*:`, "g");
    out = out.replace(re, `${en}（${zh}）:`);
  });
  const translated = zhParts.length > 0;
  const translation = breakNumberedItems(zhParts.join("\n\n"));
  out = breakNumberedItems(out);
  const hasResidualEnglish = /[A-Za-z]{4,}/.test(residualCheck);
  return { text: out, translation, translated, hasResidualEnglish };
}

// 把中文參考翻譯放最上方、原文接在後面，組成最終要存進 description 的文字（不再加註
// 「〔中文參考翻譯〕」這個標籤文字，只留下「──── 原文 ────」分隔線區分兩段）。
// safeTranslation / safeOriginal 都應該是已經 redact() 過的文字。
function composeTranslatedDescription(safeTranslation, translated, safeOriginal) {
  if (!translated) return safeOriginal;
  return `${safeTranslation}\n\n──── 原文 ────\n${safeOriginal}`;
}

function extractDoctorTag(reportText) {
  const m = reportText.match(/(開單醫師|Reported by)\s*[:：]\s*([^\s　]+)/);
  return m ? `醫師:${m[2]}` : null;
}
function extractDoctorName(reportText) {
  const m = reportText.match(/(開單醫師|Reported by)\s*[:：]\s*([^\s　]+)/);
  return m ? m[2] : null;
}

function renderDraftList() {
  const wrap = $("#import-summary");
  const list = $("#draft-list");
  if (!draftEntries.length) {
    wrap.style.display = "block";
    $("#import-summary-title").textContent = "沒有解析到可能相關的內容";
    $("#import-summary-desc").textContent = "可以嘗試直接貼上文字，或改用「新增紀錄」手動輸入。";
    list.innerHTML = "";
    return;
  }
  wrap.style.display = "block";
  const maskedCount = draftEntries.filter(d => d.hits > 0).length;
  const dupCount = draftEntries.filter(d => d.duplicate).length;
  $("#import-summary-title").textContent = `解析出 ${draftEntries.length} 筆候選紀錄`;
  const descBits = [];
  if (maskedCount) descBits.push(`${maskedCount} 筆偵測到疑似敏感資料已自動遮蔽`);
  if (dupCount) descBits.push(`${dupCount} 筆與現有資料重複，已預設不勾選`);
  $("#import-summary-desc").textContent = (descBits.length ? descBits.join("；") + "。" : "") + "請確認內容後勾選要儲存的項目，可個別調整日期、分類與標籤。";

  list.innerHTML = draftEntries.map((d, i) => `
    <div class="draft-card ${d.include ? "" : "skip"}" data-i="${i}">
      <div class="draft-top">
        <label class="draft-checkbox">
          <input type="checkbox" class="draft-include" data-i="${i}" ${d.include ? "checked" : ""}/>
          ${escapeHtml(d.title)}
        </label>
        <span style="display:flex; gap:6px;">
          ${d.duplicate ? '<span class="tag-pill" style="background:#E5E5EA;color:#6E6E73;">↺ 已存在，略過</span>' : ""}
          ${d.hits ? '<span class="tag-pill" style="background:#FFE8CC;color:#7A4A00;">⚠ 已遮蔽敏感資料</span>' : ""}
        </span>
      </div>
      ${d.convTitle ? `<div class="field-hint" style="margin:0 0 8px;">來自對話：${escapeHtml(d.convTitle)}</div>` : ""}
      <div class="draft-fields">
        <select class="draft-person" data-i="${i}">
          ${SELECTABLE_PERSONS.map(p => `<option value="${p}" ${p === (d.person || "mother") ? "selected" : ""}>${PERSON_LABELS[p]}</option>`).join("")}
        </select>
        <input type="date" class="draft-date" data-i="${i}" value="${d.date}" />
        <select class="draft-cat" data-i="${i}">
          ${SELECTABLE_CATEGORIES.map(c => `<option value="${c}" ${c === d.category ? "selected" : ""}>${CATEGORY_LABELS[c]}</option>`).join("")}
        </select>
        <select class="draft-status" data-i="${i}">
          ${Object.keys(STATUS_LABELS).map(s => `<option value="${s}" ${s === d.status ? "selected" : ""}>${STATUS_LABELS[s]}</option>`).join("")}
        </select>
        <input type="text" class="draft-tags" data-i="${i}" placeholder="標籤，用逗號分隔" value="${(d.tags || []).join(", ")}" />
      </div>
      <div class="draft-text">${escapeHtml(d.description)}</div>
    </div>
  `).join("");

  list.querySelectorAll(".draft-include").forEach(cb => cb.addEventListener("change", () => {
    const i = Number(cb.dataset.i); draftEntries[i].include = cb.checked; renderDraftList();
  }));
  list.querySelectorAll(".draft-person").forEach(sel => sel.addEventListener("change", () => {
    draftEntries[Number(sel.dataset.i)].person = sel.value;
  }));
  list.querySelectorAll(".draft-date").forEach(inp => inp.addEventListener("change", () => {
    draftEntries[Number(inp.dataset.i)].date = inp.value;
  }));
  list.querySelectorAll(".draft-cat").forEach(sel => sel.addEventListener("change", () => {
    draftEntries[Number(sel.dataset.i)].category = sel.value;
  }));
  list.querySelectorAll(".draft-status").forEach(sel => sel.addEventListener("change", () => {
    draftEntries[Number(sel.dataset.i)].status = sel.value;
  }));
  list.querySelectorAll(".draft-tags").forEach(inp => inp.addEventListener("change", () => {
    draftEntries[Number(inp.dataset.i)].tags = inp.value.split(",").map(t => t.trim()).filter(Boolean);
  }));
}

$("#parse-btn").addEventListener("click", () => {
  $("#gpt-conv-picker").style.display = "none";
  const raw = $("#import-textarea").value.trim().replace(/^\uFEFF/, "");
  if (!raw) { toast("請先貼上或上傳對話內容"); return; }
  try {
    const json = JSON.parse(raw);
    if (looksLikeStructuredHealthJson(json)) {
      draftEntries = buildDraftsFromStructuredJson(json);
    } else {
      const convs = extractChatGptConversations(json);
      if (convs.length) { openConversationPicker(convs); return; }
      draftEntries = [];
      toast("這個 JSON 不是 ChatGPT 匯出格式，也不是家人健康 JSON 格式，請確認檔案內容");
    }
  } catch {
    draftEntries = buildDraftsFromPlainText(raw);
  }
  renderDraftList();
});

$("#clear-import-btn").addEventListener("click", () => {
  $("#gpt-conv-picker").style.display = "none";
  gptConversations = [];
  gptSelectedConvIds.clear();
  $("#import-textarea").value = "";
  draftEntries = [];
  $("#import-summary").style.display = "none";
});

$("#select-all-btn").addEventListener("click", () => {
  const allOn = draftEntries.every(d => d.include);
  draftEntries.forEach(d => d.include = !allOn);
  renderDraftList();
});

$("#save-drafts-btn").addEventListener("click", async () => {
  const toSave = draftEntries.filter(d => d.include);
  if (!toSave.length) { toast("尚未勾選任何項目"); return; }
  let ok = 0;
  for (const d of toSave) {
    try {
      const payload = {
        date: d.date, time: d.time || "", title: d.title, description: d.description,
        tags: d.tags || [], category: d.category, status: d.status, person: d.person || "other",
        attachmentCount: 0, source: d.source || (d.sourceKey ? "nhi-import" : "gpt-import"), createdBy: currentUser(),
        createdAt: serverTimestamp(), updatedAt: serverTimestamp()
      };
      if (d.sourceKey) payload.sourceKey = d.sourceKey;
      if (d.meta) payload.meta = d.meta;
      await addDoc(collection(db, appConfig.recordsCollection), payload);
      ok++;
    } catch (err) { console.error(err); }
  }
  toast(`已匯入 ${ok} 筆紀錄`);
  draftEntries = [];
  $("#import-summary").style.display = "none";
  $("#import-textarea").value = "";
  setRoute("timeline");
});

// File / drag-drop wiring for import page
const dropzone = $("#dropzone");
dropzone.addEventListener("click", () => $("#file-input").click());
dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("drag"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault(); dropzone.classList.remove("drag");
  const file = e.dataTransfer.files[0];
  if (file) readImportFile(file);
});
$("#file-input").addEventListener("change", (e) => {
  const file = e.target.files[0];
  if (file) readImportFile(file);
});
function readImportFile(file) {
  const reader = new FileReader();
  reader.onload = () => { $("#import-textarea").value = String(reader.result).replace(/^\uFEFF/, ""); };
  reader.readAsText(file);
}

function readFileAsText(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).replace(/^\uFEFF/, ""));
    reader.onerror = reject;
    reader.readAsText(file);
  });
}

async function fetchExistingGptSourceKeys() {
  try {
    const snap = await getDocs(query(collection(db, appConfig.recordsCollection), where("source", "==", "gpt-import")));
    return new Set(snap.docs.map(d => d.data().sourceKey).filter(Boolean));
  } catch (err) {
    console.error(err);
    return new Set();
  }
}

async function fetchExistingNhiSourceKeys() {
  try {
    const snap = await getDocs(query(collection(db, appConfig.recordsCollection), where("source", "==", "nhi-import")));
    return new Set(snap.docs.map(d => d.data().sourceKey).filter(Boolean));
  } catch (err) {
    console.error(err);
    return new Set();
  }
}

$("#gpt-clear-old-btn").addEventListener("click", async () => {
  const person = $("#gpt-clear-person").value;
  const personLabel = PERSON_LABELS[person] || person;
  if (!(await confirmWithAccessPassword(`即將刪除「${personLabel}」所有「GPT 對話匯入」的紀錄，請輸入家人共用密碼以確認：`))) return;
  if (!confirm(`確定要刪除「${personLabel}」所有「GPT 對話匯入」的紀錄嗎？\n\n手動新增和健保快易通匯入的紀錄不會受影響，但已刪除的資料無法復原。`)) return;
  $("#gpt-clear-status").textContent = "刪除中…";
  try {
    const snap = await getDocs(query(
      collection(db, appConfig.recordsCollection),
      where("source", "==", "gpt-import"),
      where("person", "==", person)
    ));
    await Promise.all(snap.docs.map(d => deleteDoc(doc(db, appConfig.recordsCollection, d.id))));
    $("#gpt-clear-status").textContent = `已刪除 ${snap.docs.length} 筆「${personLabel}」的 GPT 匯入舊資料`;
    toast(`已刪除 ${snap.docs.length} 筆舊資料`);
  } catch (err) {
    console.error(err);
    $("#gpt-clear-status").textContent = "";
    toast("刪除失敗，請稍後再試");
  }
});

$("#nhi-clear-old-btn").addEventListener("click", async () => {
  const person = $("#nhi-clear-person").value;
  const personLabel = PERSON_LABELS[person] || person;
  if (!(await confirmWithAccessPassword(`即將刪除「${personLabel}」所有健保快易通匯入的紀錄，請輸入家人共用密碼以確認：`))) return;
  if (!confirm(`確定要刪除「${personLabel}」所有健保快易通匯入的紀錄嗎？\n\n手動新增和 GPT 對話匯入的紀錄不會受影響，但已刪除的健保資料無法復原。刪除後請重新上傳健康存摺 JSON 檔案並按「解析健康存摺資料」重新匯入。`)) return;
  $("#nhi-clear-status").textContent = "刪除中…";
  try {
    const snap = await getDocs(query(
      collection(db, appConfig.recordsCollection),
      where("source", "==", "nhi-import"),
      where("person", "==", person)
    ));
    await Promise.all(snap.docs.map(d => deleteDoc(doc(db, appConfig.recordsCollection, d.id))));
    $("#nhi-clear-status").textContent = `已刪除 ${snap.docs.length} 筆「${personLabel}」的舊健保匯入紀錄，可以重新匯入了`;
    toast(`已刪除 ${snap.docs.length} 筆舊資料`);
  } catch (err) {
    console.error(err);
    $("#nhi-clear-status").textContent = "";
    toast("刪除失敗，請稍後再試");
  }
});

// ============================================================================
// 健康存摺 JSON 匯入（單一檔案，涵蓋門診/用藥/檢驗/影像/過敏/疫苗/健檢/癌篩）
// ============================================================================
function hbIsoDate(yyyymmdd) {
  if (!yyyymmdd || String(yyyymmdd).length !== 8) return null;
  const s = String(yyyymmdd);
  return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}`;
}

function isHealthBankJson(json) {
  return !!(json && json.myhealthbank && json.myhealthbank.bdata);
}

// ---- r1: 門診（每筆已同時包含診斷與醫囑/用藥項目，不需要再跨檔比對）----
function parseHbVisits(bdata) {
  const raw = bdata.r1 || [];
  if (!Array.isArray(raw)) return [];
  return raw.map(v => {
    const subDiag = [];
    for (let i = 14; i <= 26; i += 2) {
      const code = v[`r1.${i}`], name = v[`r1.${i + 1}`];
      if (code || name) subDiag.push(`${code || ""} ${name || ""}`.trim());
    }
    const orders = [], drugs = [];
    (v.r1_1 || []).forEach(item => {
      const days = item["r1_1.4"];
      const name = item["r1_1.2"];
      if (!name) return;
      if (days && days !== "0") drugs.push({ name, qty: item["r1_1.3"], days });
      else orders.push(name);
    });
    return {
      institution: v["r1.4"] || "", date: hbIsoDate(v["r1.5"]),
      mainDiagCode: v["r1.8"] || "", mainDiagName: v["r1.9"] || "",
      subDiag, orders, drugs
    };
  }).filter(v => v.date);
}

function mergeHbVisits(rawGroups) {
  const clusters = {};
  rawGroups.forEach(g => {
    const key = `${g.institution}::${g.date}::${g.mainDiagCode}`;
    clusters[key] = clusters[key] || {
      institution: g.institution, date: g.date, diagCode: g.mainDiagCode, mainDiagName: g.mainDiagName,
      subDiag: new Set(), orders: new Set(), drugMap: new Map(), count: 0
    };
    const c = clusters[key];
    c.count++;
    g.subDiag.forEach(s => c.subDiag.add(s));
    g.orders.forEach(o => c.orders.add(o));
    g.drugs.forEach(d => {
      const dk = `${d.name}__${d.days}__${d.qty}`;
      if (!c.drugMap.has(dk)) c.drugMap.set(dk, d);
    });
  });
  return Object.values(clusters);
}

function buildHbVisitDrafts(bdata, person) {
  const clusters = mergeHbVisits(parseHbVisits(bdata));
  return clusters.map(c => {
    const subDiag = [...c.subDiag], orders = [...c.orders], drugList = [...c.drugMap.values()];
    const parts = [];
    if (c.count > 1) parts.push(`（本次為連續處方箋，健保資料顯示共 ${c.count} 次調劑紀錄，已自動合併為一筆）`);
    if (c.mainDiagName) parts.push(`【主診斷】${c.diagCode} ${c.mainDiagName}`);
    if (subDiag.length) parts.push(`【次診斷】\n` + subDiag.map(s => `・${s}`).join("\n"));
    if (orders.length) parts.push(`【醫囑/處置項目】\n` + orders.map(s => `・${s}`).join("\n"));
    const drugLines = drugList.map(d => `・${d.name} － 每次${d.days || "?"}天，總量${d.qty || "?"}`);
    if (drugLines.length) parts.push(`【用藥】\n` + drugLines.join("\n"));
    const description = parts.join("\n\n");
    const { text: safeDesc, hits } = redact(description);
    const category = "visit"; // 「用藥」分類已停用，純領藥紀錄併入「就診」
    return {
      date: c.date, category, status: "done", person,
      title: `${c.institution}｜${c.mainDiagName || "門診"}`.slice(0, 36),
      description: safeDesc, tags: [c.institution].filter(Boolean), hits, include: true,
      sourceKey: `nhi:visit:${c.date}:${c.institution}:${c.diagCode}`,
      meta: {
        mainDiagnosis: c.mainDiagName || null, subDiagnosis: subDiag, orders,
        medications: drugList.map(d => `${d.name} － 每次${d.days || "?"}天，總量${d.qty || "?"}`),
        isRefill: c.count > 1, refillCount: c.count > 1 ? c.count : null, doctor: null
      }
    };
  });
}

// ---- r7: 檢驗檢查結果（依機構＋日期分組）----
function buildHbLabDrafts(bdata, person) {
  const raw = bdata.r7 || [];
  if (!Array.isArray(raw)) return [];
  const items = raw.map(v => ({
    institution: v["r7.4"] || "", examDate: hbIsoDate(v["r7.6"]) || hbIsoDate(v["r7.5"]),
    itemName: v["r7.10"] || "", value: v["r7.11"] || "", ref: v["r7.12"] || ""
  })).filter(i => i.examDate);
  const groups = {};
  items.forEach(it => {
    const key = `${it.institution}::${it.examDate}`;
    (groups[key] = groups[key] || { institution: it.institution, examDate: it.examDate, items: [] }).items.push(it);
  });
  return Object.values(groups).map(g => {
    const lines = g.items.map(it => {
      const ref = it.ref && it.ref !== "[][]" && it.ref !== "[無][無]" ? `（參考值 ${it.ref}）` : "";
      return `・${it.itemName}：${it.value}${ref}`;
    });
    const description = `【檢驗項目共 ${g.items.length} 項】\n${lines.join("\n")}`;
    const { text: safeDesc, hits } = redact(description);
    return {
      date: g.examDate, category: "exam", status: "done", person,
      title: `${g.institution}｜檢驗結果（${g.items.length}項）`.slice(0, 36),
      description: safeDesc, tags: [g.institution].filter(Boolean), hits, include: true,
      sourceKey: `nhi:lab:${g.examDate}:${g.institution}`
    };
  });
}

// ---- r8: 影像或病理檢查資料（同一檢查代碼的重複報告會自動去重合併）----
function buildHbImagingDrafts(bdata, person) {
  const raw = bdata.r8 || [];
  if (!Array.isArray(raw)) return [];
  const items = raw.map(v => ({
    institution: v["r8.4"] || "", examDate: hbIsoDate(v["r8.6"]) || hbIsoDate(v["r8.5"]),
    orderCode: v["r8.8"] || "", orderName: v["r8.9"] || "",
    reportText: (v["r8.10"] || "").replace(/\s+/g, " ").trim()
  })).filter(i => i.examDate);
  const clusters = {};
  items.forEach(g => {
    const key = `${g.institution}::${g.examDate}::${g.orderCode || g.orderName}`;
    clusters[key] = clusters[key] || { institution: g.institution, examDate: g.examDate, orderName: g.orderName, orderCode: g.orderCode, reportTexts: [] };
    if (g.reportText && !clusters[key].reportTexts.includes(g.reportText)) clusters[key].reportTexts.push(g.reportText);
  });
  return Object.values(clusters).map(c => {
    const combinedReport = c.reportTexts.join("\n\n");
    const { text: annotatedText, translation, translated, hasResidualEnglish } = translateNhiReportText(combinedReport);
    const { text: safeOriginal, hits: hitsOriginal } = redact(annotatedText);
    const { text: safeTranslation, hits: hitsTranslation } = redact(translation);
    const doctorTag = extractDoctorTag(combinedReport);
    const tags = [c.institution, doctorTag].filter(Boolean);
    let description = composeTranslatedDescription(safeTranslation, translated, safeOriginal);
    if (c.reportTexts.length > 1) description = `（此檢查在健保資料中有 ${c.reportTexts.length} 段報告內容，已合併呈現）\n\n` + description;
    if (hasResidualEnglish) description = "⚠️ 部分內容為英文原文，系統未能自動對照翻譯，建議自行確認或詢問醫師。\n\n" + description;
    return {
      date: c.examDate, category: "exam", status: "done", person,
      title: `${c.institution}｜${c.orderName || "檢查報告"}`.slice(0, 36),
      description, tags, hits: hitsOriginal + hitsTranslation, include: true,
      sourceKey: `nhi:exam:${c.examDate}:${c.institution}:${c.orderCode || c.orderName}`,
      meta: { doctor: extractDoctorName(combinedReport), mainDiagnosis: null, subDiagnosis: [], orders: [], medications: [], isRefill: false, refillCount: null }
    };
  });
}

// ---- r4: 藥物過敏／不良反應記錄（新類別，安全性資訊，狀態預設「追蹤中」）----
function buildHbAllergyDrafts(bdata, person) {
  const raw = bdata.r4 || [];
  if (!Array.isArray(raw)) return [];
  return raw.map(v => {
    const drugName = (v["r4.2"] || "").replace(/,+$/, "").split(",").filter((x, i, a) => a.indexOf(x) === i).join("、");
    if (!drugName) return null;
    const date = hbIsoDate(v["r4.1"]);
    const institution = v["r4.5"] || "";
    const description = `【過敏／不良反應藥物】${drugName}\n【通報機構】${institution}\n\n⚠️ 就醫或領藥時請主動告知醫師/藥師此藥物過敏史。`;
    const { text: safeDesc, hits } = redact(description);
    return {
      date: date || todayStr(), category: "symptom", status: "tracking", person,
      title: `藥物過敏：${drugName}`.slice(0, 36),
      description: safeDesc, tags: [institution, "藥物過敏"].filter(Boolean), hits, include: true,
      sourceKey: `nhi:allergy:${date}:${institution}:${drugName}`
    };
  }).filter(Boolean);
}

// ---- r6: 疫苗接種記錄（新類別）----
function buildHbVaccineDrafts(bdata, person) {
  const raw = bdata.r6 || [];
  if (!Array.isArray(raw)) return [];
  return raw.map(v => {
    const vaccineName = v["r6.3"] || "";
    if (!vaccineName) return null;
    const date = hbIsoDate(v["r6.1"]);
    const institution = v["r6.5"] || "";
    const description = `【疫苗】${vaccineName}\n【接種機構】${institution}`;
    const { text: safeDesc, hits } = redact(description);
    return {
      date: date || todayStr(), category: "visit", status: "done", person,
      title: `疫苗接種：${vaccineName}`.slice(0, 36),
      description: safeDesc, tags: [institution].filter(Boolean), hits, include: true,
      sourceKey: `nhi:vaccine:${date}:${vaccineName}`
    };
  }).filter(Boolean);
}

// ---- r10: 成人預防保健檢查（欄位對照複雜，僅標註機構/日期/異常提醒，其餘原始數值列出供參考）----
// 欄位對照已用使用者提供的官方畫面截圖逐一核對確認（身高體重、血壓、血脂、血糖、腎功能、肝功能）。
// r10.28~30（推測為尿酸）與 r10.35~42（用途不確定，部分紀錄為潛血檢查陰性/陽性）因無法完全比對確認，
// 保留原始數值並標註，不強行貼上可能錯誤的項目名稱。
function buildHbCheckupDrafts(bdata, person) {
  const raw = bdata.r10 || [];
  if (!Array.isArray(raw)) return [];
  return raw.map((v, idx) => {
    const institution = v["r10.2"] || "";
    const date = hbIsoDate(v["r10.5"]);
    const g = (key) => v[key] || "";
    const parts = [];
    const remarks = [];

    if (g("r10.6") || g("r10.7") || g("r10.8") || g("r10.9")) {
      const bits = [];
      if (g("r10.6")) bits.push(`身高 ${g("r10.6")} cm`);
      if (g("r10.7")) bits.push(`體重 ${g("r10.7")} kg`);
      if (g("r10.8")) bits.push(`BMI ${g("r10.8")}`);
      if (g("r10.9")) bits.push(`腰圍 ${g("r10.9")} cm`);
      parts.push(`【身高體重】${bits.join("，")}`);
    }
    if (g("r10.10") || g("r10.11")) {
      parts.push(`【血壓】收縮壓 ${g("r10.10") || "?"} / 舒張壓 ${g("r10.11") || "?"} mmHg${g("r10.13") ? `（${g("r10.13")}）` : ""}`);
      if (g("r10.13") && g("r10.13") !== "正常") remarks.push(`血壓：${g("r10.13")}`);
    }
    if (g("r10.14") || g("r10.15") || g("r10.16") || g("r10.17")) {
      const bits = [];
      if (g("r10.14")) bits.push(`總膽固醇 ${g("r10.14")}`);
      if (g("r10.15")) bits.push(`三酸甘油脂 ${g("r10.15")}`);
      if (g("r10.16")) bits.push(`HDL ${g("r10.16")}`);
      if (g("r10.17")) bits.push(`LDL ${g("r10.17")}`);
      parts.push(`【血脂肪】${bits.join("、")} mg/dl${g("r10.19") ? `（${g("r10.19")}）` : ""}`);
      if (g("r10.19") && g("r10.19") !== "正常") remarks.push(`血脂肪：${g("r10.19")}`);
    }
    if (g("r10.20")) {
      parts.push(`【血糖】飯前血糖 ${g("r10.20")} mg/dl${g("r10.22") ? `（${g("r10.22")}）` : ""}`);
      if (g("r10.22") && g("r10.22") !== "正常") remarks.push(`血糖：${g("r10.22")}`);
    }
    if (g("r10.23") || g("r10.24") || g("r10.25")) {
      const bits = [];
      if (g("r10.23")) bits.push(`尿素氮 ${g("r10.23")} mmol/L`);
      if (g("r10.24")) bits.push(`肌酸酐 ${g("r10.24")} umol/L`);
      if (g("r10.25")) bits.push(`腎絲球過濾率 ${g("r10.25")} ml/min/1.73m2`);
      parts.push(`【腎功能】${bits.join("、")}${g("r10.27") ? `（${g("r10.27")}）` : ""}`);
      if (g("r10.27") && g("r10.27") !== "正常") remarks.push(`腎功能：${g("r10.27")}`);
    }
    if (g("r10.31") || g("r10.32")) {
      const bits = [];
      if (g("r10.31")) bits.push(`SGOT(AST) ${g("r10.31")}`);
      if (g("r10.32")) bits.push(`SGPT(ALT) ${g("r10.32")}`);
      parts.push(`【肝功能】${bits.join("、")} IU/l${g("r10.34") ? `（${g("r10.34")}）` : ""}`);
      if (g("r10.34") && g("r10.34") !== "正常") remarks.push(`肝功能：${g("r10.34")}`);
    }
    // 尿酸與剩餘欄位（r10.28-30、r10.35-42）尚未完全比對確認，保留原始值供參考
    const residualKeys = ["r10.28", "r10.29", "r10.30", "r10.35", "r10.36", "r10.37", "r10.38", "r10.39", "r10.40", "r10.41", "r10.42"];
    const residual = residualKeys.filter(k => g(k)).map(k => `${k}=${g(k)}`);
    if (residual.length) parts.push(`（其餘欄位尚未完全對照確認，原始值：${residual.join("　")}）`);

    if (remarks.length) parts.unshift(`【提醒】${remarks.join("；")}`);
    if (!parts.length) parts.push("（此次檢查資料欄位為空）");

    const description = parts.join("\n\n");
    const { text: safeDesc, hits } = redact(description);
    return {
      date: date || todayStr(), category: "exam", status: "done", person,
      title: `${institution}｜成人預防保健檢查`.slice(0, 36),
      description: safeDesc, tags: [institution].filter(Boolean), hits, include: true,
      sourceKey: `nhi:checkup:${date}:${institution}:${idx}`
    };
  });
}

// ---- r11: 癌症篩檢（結構清楚：篩檢類型 + 逐次結果）----
function buildHbScreeningDrafts(bdata, person) {
  const raw = bdata.r11 || [];
  if (!Array.isArray(raw)) return [];
  const drafts = [];
  raw.forEach(group => {
    const screeningType = group["r11.1"] || "癌症篩檢";
    const itemName = group["r11.2"] || "";
    (group.r11_1 || []).forEach(entry => {
      const date = hbIsoDate(entry["r11_1.1"]);
      const institution = entry["r11_1.2"] || "";
      const result = entry["r11_1.3"] || "";
      const advice = entry["r11_1.4"] || "";
      const description = [
        itemName ? `【檢查項目】${itemName}` : "",
        result ? `【結果】${result}` : "",
        advice ? `【說明】${advice}` : ""
      ].filter(Boolean).join("\n\n");
      const { text: safeDesc, hits } = redact(description);
      drafts.push({
        date: date || todayStr(), category: "exam", status: "done", person,
        title: `${institution}｜${screeningType}`.slice(0, 36),
        description: safeDesc, tags: [institution].filter(Boolean), hits, include: true,
        sourceKey: `nhi:screening:${date}:${institution}:${screeningType}`
      });
    });
  });
  return drafts;
}

function buildDraftsFromHealthBankJson(bdata, person) {
  return [].concat(
    buildHbVisitDrafts(bdata, person),
    buildHbLabDrafts(bdata, person),
    buildHbImagingDrafts(bdata, person),
    buildHbAllergyDrafts(bdata, person),
    buildHbVaccineDrafts(bdata, person),
    buildHbCheckupDrafts(bdata, person),
    buildHbScreeningDrafts(bdata, person)
  );
}

let hbFile = null;
const hbDropzone = $("#hb-dropzone");
hbDropzone.addEventListener("click", () => $("#hb-file-input").click());
hbDropzone.addEventListener("dragover", (e) => { e.preventDefault(); hbDropzone.classList.add("drag"); });
hbDropzone.addEventListener("dragleave", () => hbDropzone.classList.remove("drag"));
hbDropzone.addEventListener("drop", (e) => {
  e.preventDefault(); hbDropzone.classList.remove("drag");
  if (e.dataTransfer.files[0]) setHbFile(e.dataTransfer.files[0]);
});
$("#hb-file-input").addEventListener("change", (e) => { if (e.target.files[0]) setHbFile(e.target.files[0]); e.target.value = ""; });
function setHbFile(file) {
  hbFile = file;
  $("#hb-file-status").textContent = `已選取：${file.name}`;
}
$("#hb-clear-file-btn").addEventListener("click", () => { hbFile = null; $("#hb-file-status").textContent = ""; });

$("#hb-parse-btn").addEventListener("click", async () => {
  if (!hbFile) { toast("請先選取或拖曳健康存摺 JSON 檔案"); return; }
  const person = $("#hb-person").value;
  $("#hb-file-status").textContent = "解析中…";
  try {
    const text = await readFileAsText(hbFile);
    const json = JSON.parse(text);
    if (!isHealthBankJson(json)) {
      toast("這個檔案看起來不是健康存摺 JSON 格式（找不到 myhealthbank.bdata），請確認檔案內容");
      $("#hb-file-status").textContent = "";
      return;
    }
    const bdata = json.myhealthbank.bdata;
    let allDrafts = buildDraftsFromHealthBankJson(bdata, person);

    const existingKeys = await fetchExistingNhiSourceKeys();
    allDrafts.forEach(d => {
      if (d.sourceKey && existingKeys.has(d.sourceKey)) { d.duplicate = true; d.include = false; }
    });
    allDrafts.sort((a, b) => (a.date || "").localeCompare(b.date || ""));

    draftEntries = allDrafts;
    $("#hb-file-status").textContent = `已解析完成，共 ${allDrafts.length} 筆候選紀錄`;
    hbFile = null;
    renderDraftList();
  } catch (err) {
    console.error(err);
    toast("解析失敗，請確認這是健康存摺匯出的 JSON 檔案");
    $("#hb-file-status").textContent = "";
  }
});

// ============================================================================
// Boot
// ============================================================================
initLockScreen();
