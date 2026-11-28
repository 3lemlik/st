// =====================================================================
//  AM STUDY — Cloudflare Worker
//  يحفظ مفاتيح Gemini، يتأكد من حساب الطالب (Firebase)، يطبّق الحدود
//  اليومية، ويوصل الطلب لـ Gemini ويرجّع الجواب بالبث (stream).
//
//  المتغيرات (Settings > Variables):
//    GEMINI_KEYS          (Secret)  المفاتيح، كل مفتاح بسطر أو بينهم فاصلة
//    FIREBASE_PROJECT_ID  (Text)    معرّف مشروع Firebase
//    ADMIN_EMAILS         (Text)    إيميل الأدمن (أكثر من واحد بينهم فاصلة)
//    ALLOWED_ORIGINS      (Text)    اختياري: رابط موقعك مثل https://user.github.io
//  الربط (Bindings):
//    DB  →  قاعدة D1
//  تصميم وبرمجة علي مالك
// =====================================================================

const FEATURES = ["summary", "quiz", "cards", "explain", "solve", "research"];

const DEFAULT_SETTINGS = {
  enabled: true,
  announcement: "",
  requireVerified: true,
  dailyTotal: 15,
  limits: { summary: 5, quiz: 5, cards: 5, explain: 10, solve: 5, research: 3 },
  featuresOn: { summary: true, quiz: true, cards: true, explain: true, solve: true, research: true },
  maxFileMB: 15,
  maxImages: 10,
  ipDaily: 80,
  models: ["gemini-flash-latest", "gemini-3.5-flash", "gemini-3.5-flash-lite", "gemini-flash-lite-latest"],
};

const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS users(uid TEXT PRIMARY KEY, email TEXT, name TEXT, dept TEXT, created INTEGER, last_seen INTEGER, banned INTEGER DEFAULT 0, bonus INTEGER DEFAULT 0, total INTEGER DEFAULT 0, note TEXT)",
  "CREATE TABLE IF NOT EXISTS usage(uid TEXT, day TEXT, feature TEXT, n INTEGER DEFAULT 0, PRIMARY KEY(uid,day,feature))",
  "CREATE TABLE IF NOT EXISTS ipuse(ip TEXT, day TEXT, n INTEGER DEFAULT 0, PRIMARY KEY(ip,day))",
  "CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT, day TEXT, feature TEXT, ts INTEGER, ok INTEGER, ms INTEGER, tokens INTEGER, model TEXT, k INTEGER, err TEXT)",
  "CREATE INDEX IF NOT EXISTS runs_day ON runs(day)",
  "CREATE INDEX IF NOT EXISTS runs_uid ON runs(uid, ts)",
  "CREATE TABLE IF NOT EXISTS keystat(day TEXT, k INTEGER, ok INTEGER DEFAULT 0, fail INTEGER DEFAULT 0, last_err TEXT, last_ts INTEGER, PRIMARY KEY(day,k))",
  "CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT)",
];

// ---------- حالة داخل الذاكرة (لكل نسخة من الـ Worker) ----------
let schemaReady = false;
let jwksCache = { keys: null, exp: 0 };
let settingsCache = { v: null, exp: 0 };
let rr = Math.floor(Math.random() * 1000);
const keyCooldown = new Map(); // k -> timestamp until which the key is resting

// ---------- أدوات عامة ----------
const now = () => Date.now();
// اليوم حسب توقيت بغداد (UTC+3)
const dayKey = (t = now()) => new Date(t + 3 * 3600e3).toISOString().slice(0, 10);

function corsHeaders(req, env) {
  const origin = req.headers.get("Origin") || "";
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
  const ok = !allowed.length || allowed.includes(origin) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
  return {
    "Access-Control-Allow-Origin": ok ? origin || "*" : allowed[0],
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Authorization,Content-Type",
    "Access-Control-Expose-Headers": "X-Used,X-Limit,X-Feature-Used,X-Feature-Limit",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

function json(data, status, cors) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { "Content-Type": "application/json; charset=utf-8", ...cors },
  });
}
const fail = (code, msg, status, cors) => json({ error: code, msg }, status || 400, cors);

function getKeys(env) {
  return (env.GEMINI_KEYS || "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}
const maskKey = (k) => (k ? "••••" + k.slice(-4) : "");

async function ensureSchema(env) {
  if (schemaReady) return;
  await env.DB.batch(SCHEMA.map((s) => env.DB.prepare(s)));
  schemaReady = true;
}

async function getSettings(env, fresh) {
  if (!fresh && settingsCache.v && settingsCache.exp > now()) return settingsCache.v;
  const row = await env.DB.prepare("SELECT v FROM settings WHERE k='main'").first();
  let s = {};
  try { s = row ? JSON.parse(row.v) : {}; } catch (e) { s = {}; }
  const merged = {
    ...DEFAULT_SETTINGS, ...s,
    limits: { ...DEFAULT_SETTINGS.limits, ...(s.limits || {}) },
    featuresOn: { ...DEFAULT_SETTINGS.featuresOn, ...(s.featuresOn || {}) },
  };
  if (!Array.isArray(merged.models) || !merged.models.length) merged.models = DEFAULT_SETTINGS.models;
  settingsCache = { v: merged, exp: now() + 30e3 };
  return merged;
}

// ---------- التحقق من توكن Firebase ----------
function b64urlToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
const b64urlJson = (s) => JSON.parse(new TextDecoder().decode(b64urlToBytes(s)));

async function getJwks() {
  if (jwksCache.keys && jwksCache.exp > now()) return jwksCache.keys;
  const r = await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com");
  if (!r.ok) throw new Error("jwks");
  const data = await r.json();
  const m = /max-age=(\d+)/.exec(r.headers.get("Cache-Control") || "");
  jwksCache = { keys: data.keys || [], exp: now() + (m ? +m[1] * 1000 : 3600e3) };
  return jwksCache.keys;
}

async function verifyFirebaseToken(token, projectId) {
  const parts = (token || "").split(".");
  if (parts.length !== 3) throw new Error("format");
  const header = b64urlJson(parts[0]);
  const payload = b64urlJson(parts[1]);
  if (header.alg !== "RS256") throw new Error("alg");
  const t = Math.floor(now() / 1000);
  if (payload.aud !== projectId) throw new Error("aud");
  if (payload.iss !== "https://securetoken.google.com/" + projectId) throw new Error("iss");
  if (!payload.sub || typeof payload.sub !== "string") throw new Error("sub");
  if (payload.exp < t) throw new Error("expired");
  if (payload.iat > t + 300) throw new Error("iat");
  let keys = await getJwks();
  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) { jwksCache.exp = 0; keys = await getJwks(); jwk = keys.find((k) => k.kid === header.kid); }
  if (!jwk) throw new Error("kid");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlToBytes(parts[2]), new TextEncoder().encode(parts[0] + "." + parts[1]));
  if (!ok) throw new Error("sig");
  return payload;
}

async function auth(req, env) {
  const h = req.headers.get("Authorization") || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  if (!token) return null;
  try {
    const p = await verifyFirebaseToken(token, env.FIREBASE_PROJECT_ID);
    const provider = (p.firebase && p.firebase.sign_in_provider) || "";
    const email = (p.email || "").toLowerCase();
    const verified = !!p.email_verified || provider === "google.com";
    const admins = (env.ADMIN_EMAILS || "").toLowerCase().split(",").map((s) => s.trim()).filter(Boolean);
    return { uid: p.sub, email, name: p.name || "", verified, provider, admin: verified && admins.includes(email) };
  } catch (e) {
    return null;
  }
}

// ---------- الاستخدام والحدود ----------
async function usageToday(env, uid, day) {
  const r = await env.DB.prepare("SELECT feature, n FROM usage WHERE uid=? AND day=?").bind(uid, day).all();
  const by = {};
  let total = 0;
  for (const row of r.results || []) { by[row.feature] = row.n; total += row.n; }
  return { by, total };
}

async function touchUser(env, u) {
  const t = now();
  await env.DB.prepare(
    "INSERT INTO users(uid,email,name,created,last_seen) VALUES(?,?,?,?,?) ON CONFLICT(uid) DO UPDATE SET email=excluded.email, last_seen=excluded.last_seen, name=CASE WHEN users.name IS NULL OR users.name='' THEN excluded.name ELSE users.name END"
  ).bind(u.uid, u.email, u.name, t, t).run();
  return env.DB.prepare("SELECT * FROM users WHERE uid=?").bind(u.uid).first();
}

function limitsFor(settings, row, admin) {
  const bonus = (row && row.bonus) || 0;
  return {
    total: admin ? 9999 : Math.max(0, (settings.dailyTotal || 0) + bonus),
    per: Object.fromEntries(FEATURES.map((f) => [f, admin ? 9999 : Math.max(0, (settings.limits[f] || 0) + (bonus > 0 ? Math.ceil(bonus / 2) : 0))])),
  };
}

// ---------- بناء الطلب لـ Gemini ----------
const LANG = {
  ar_en: "اكتب بالعربية الفصحى المبسطة، واكتب المصطلحات العلمية والهندسية بالإنكليزية بين قوسين بعد المصطلح العربي أول مرة يُذكر.",
  ar: "اكتب بالعربية الفصحى المبسطة فقط.",
  en: "Write the whole answer in clear academic English.",
};

const clampInt = (v, a, b, d) => { v = parseInt(v, 10); return isNaN(v) ? d : Math.min(b, Math.max(a, v)); };
const pick = (v, list, d) => (list.includes(v) ? v : d);
const clean = (s, max) => String(s || "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "").slice(0, max);

function buildPrompt(feature, body) {
  const o = body.opts || {};
  const dept = clean(body.dept, 60) || "عام";
  const lang = LANG[pick(body.lang, Object.keys(LANG), "ar_en")];
  const extra = clean(o.focus, 500);
  const sys = [
    "أنت مساعد دراسي أكاديمي لطلاب الجامعات العراقية، تخصص الطالب: " + dept + ".",
    lang,
    "التزم بمحتوى المادة المرفقة ولا تضف معلومات غير صحيحة. إذا كان شيء غير واضح في المادة قل ذلك بصراحة.",
    "ممنوع منعاً باتاً اختراع مصادر أو مراجع أو أسماء مؤلفين أو سنوات نشر أو أرقام صفحات أو روابط أو DOI.",
    "اكتب المعادلات بصيغة LaTeX بين $...$ للسطر و $$...$$ للمعادلة المستقلة، واذكر الوحدات دائماً.",
    "استخدم Markdown مرتب: عناوين ##، نقاط، جداول عند المقارنة، وخط عريض للمفاهيم المهمة. لا تبدأ بمقدمة عن نفسك.",
  ].join("\n");

  let task = "", cfg = { temperature: 0.4, maxOutputTokens: 8192 }, schema = null;

  if (feature === "summary") {
    const len = pick(o.length, ["short", "mid", "long"], "mid");
    const fmt = pick(o.format, ["points", "notes", "exam"], "notes");
    task = "لخّص المادة المرفقة (ملزمة/محاضرة). " +
      { short: "ملخص مختصر جداً يغطي الأفكار الأساسية فقط بصفحة تقريباً.", mid: "ملخص متوسط يغطي كل المواضيع بدون حشو.", long: "ملخص مفصل يغطي كل جزء بالترتيب مع الأمثلة المهمة والمعادلات." }[len] + " " +
      { points: "اكتبه على شكل نقاط مرتبة تحت عناوين المواضيع.", notes: "اكتبه كمذكرة دراسية: عنوان لكل موضوع، شرح قصير، ثم أهم النقاط والمعادلات والتعاريف.", exam: "ركّز على ما يأتي بالامتحان: التعاريف، القوانين، الفروقات (بجدول)، الخطوات، وأسئلة متوقعة بنهاية الملخص." }[fmt] +
      " اختم بقسم «## أهم 10 نقاط للمراجعة السريعة».";
  } else if (feature === "quiz") {
    const n = clampInt(o.count, 3, 30, 10);
    const type = pick(o.type, ["mcq", "tf", "essay", "mix"], "mcq");
    const lvl = pick(o.level, ["easy", "mid", "hard"], "mid");
    task = "كوّن " + n + " سؤال امتحاني من المادة المرفقة فقط. نوع الأسئلة: " +
      { mcq: "اختيار من متعدد (4 اختيارات)", tf: "صح أو خطأ", essay: "أسئلة مقالية قصيرة", mix: "مزيج من اختيار من متعدد وصح وخطأ ومقالي" }[type] +
      ". مستوى الصعوبة: " + { easy: "سهل", mid: "متوسط", hard: "صعب (تطبيق وتحليل ومسائل)" }[lvl] +
      ". لكل سؤال اكتب شرح قصير للجواب الصحيح. لأسئلة الصح والخطأ اجعل choices = [\"صح\",\"خطأ\"] (أو True/False بالإنكليزية). للمقالي اترك choices فارغة واكتب الجواب النموذجي في answerText. answer هو رقم الاختيار الصحيح ابتداءً من 0 (للمقالي اكتب -1).";
    schema = {
      type: "OBJECT",
      properties: {
        title: { type: "STRING" },
        questions: {
          type: "ARRAY",
          items: {
            type: "OBJECT",
            properties: {
              type: { type: "STRING", enum: ["mcq", "tf", "essay"] },
              q: { type: "STRING" },
              choices: { type: "ARRAY", items: { type: "STRING" } },
              answer: { type: "INTEGER" },
              answerText: { type: "STRING" },
              explain: { type: "STRING" },
            },
            required: ["type", "q", "choices", "answer", "explain"],
          },
        },
      },
      required: ["title", "questions"],
    };
    cfg.temperature = 0.6;
  } else if (feature === "cards") {
    const n = clampInt(o.count, 5, 40, 15);
    task = "كوّن " + n + " بطاقة مراجعة (Flashcards) من المادة المرفقة. الوجه الأمامي: مصطلح أو سؤال قصير. الوجه الخلفي: تعريف أو جواب مختصر وواضح (سطرين كحد أقصى).";
    schema = {
      type: "OBJECT",
      properties: {
        title: { type: "STRING" },
        cards: { type: "ARRAY", items: { type: "OBJECT", properties: { front: { type: "STRING" }, back: { type: "STRING" } }, required: ["front", "back"] } },
      },
      required: ["title", "cards"],
    };
  } else if (feature === "explain") {
    const lvl = pick(o.level, ["simple", "normal", "deep"], "simple");
    task = "اشرح المادة أو الفقرة المرفقة " +
      { simple: "بأبسط شكل ممكن كأنك تشرح لطالب ما فاهم شي، مع مثال من الحياة اليومية.", normal: "شرح واضح بمستوى طالب جامعي مع مثال تطبيقي.", deep: "شرح عميق ومفصل مع الاشتقاقات والحالات الخاصة والأخطاء الشائعة." }[lvl] +
      (clean(o.question, 1000) ? " سؤال الطالب تحديداً: «" + clean(o.question, 1000) + "»." : "") +
      " اختم بـ «## تأكد من فهمك» فيه 3 أسئلة قصيرة مع أجوبتها.";
  } else if (feature === "solve") {
    task = "حل المسألة أو المسائل المرفقة خطوة بخطوة: اكتب المعطيات والمطلوب، ثم القانون المستخدم، ثم التعويض مع الوحدات، ثم الجواب النهائي بخط عريض. إذا كانت الصورة غير واضحة أو ينقص معطى قل ذلك بدل التخمين. اختم بملاحظة عن الخطأ الشائع بهذا النوع من المسائل." +
      (clean(o.question, 1000) ? " ملاحظة الطالب: «" + clean(o.question, 1000) + "»." : "");
    cfg.temperature = 0.2;
  } else if (feature === "research") {
    const kind = pick(o.kind, ["titles", "plan", "intro", "review", "method"], "plan");
    const topic = clean(o.topic, 400) || "(الموضوع غير محدد، استخرجه من المادة المرفقة إن وجدت)";
    const level = pick(o.level, ["report", "grad", "master"], "grad");
    const lv = { report: "تقرير جامعي قصير", grad: "بحث تخرج (مرحلة رابعة)", master: "رسالة ماجستير" }[level];
    task = "أنت مشرف أكاديمي تساعد الطالب ب" + lv + ". موضوع/مجال البحث: «" + topic + "». " +
      {
        titles: "اقترح 10 عناوين بحث قوية وقابلة للتنفيذ بإمكانيات طالب عراقي، ولكل عنوان: سطر عن الفكرة، ولماذا هو مناسب، ونوع الدراسة (نظرية/ميدانية/تطبيقية/تصميمية).",
        plan: "اكتب خطة بحث كاملة: العنوان، مشكلة البحث، أهمية البحث، أهداف البحث، حدود البحث (موضوعية/مكانية/زمانية)، تحديد المصطلحات، ثم هيكل الفصول مع العناوين الفرعية لكل فصل ووصف قصير لما يكتب بكل جزء.",
        intro: "اكتب مسودة للفصل الأول: المقدمة، مشكلة البحث، الأهمية، الأهداف، الحدود. اكتبها بلغة أكاديمية رصينة كنقطة انطلاق يعدّل عليها الطالب بأسلوبه. لا تضع أي استشهادات أو مراجع، وضع [مصدر] في المواضع التي يجب على الطالب أن يضع فيها مرجعاً حقيقياً.",
        review: "إذا أرفق الطالب مصادر (ملفات): لخّص كل مصدر مرفق بشكل منفصل (فكرته، منهجه، نتائجه، علاقته بالبحث) ثم اكتب فقرة دراسات سابقة تربط بينها، ولا تذكر إلا المصادر المرفقة فعلاً. إذا ما أرفق شي: اشرح شلون يكتب الدراسات السابقة واقترح كلمات بحث (عربي وإنكليزي) ومواقع حقيقية للبحث مثل Google Scholar والمجلات الأكاديمية العراقية IASJ.",
        method: "اقترح منهجية البحث المناسبة: نوع المنهج، أدوات جمع البيانات (استبيان/مقابلة/ملاحظة/تحليل نماذج)، العينة، طريقة التحليل، ومثال على محاور استبيان أو استمارة تحليل إذا كان مناسباً.",
      }[kind] +
      " تذكير: لا تخترع أي مرجع أبداً. بالنهاية أضف «## كلمات للبحث عن مصادر حقيقية» بالعربي والإنكليزي.";
    cfg.temperature = 0.7;
  }
  if (extra) task += "\nملاحظة إضافية من الطالب: " + extra;
  if (schema) { cfg.responseMimeType = "application/json"; cfg.responseSchema = schema; }
  return { sys, task, cfg };
}

function buildParts(body, settings) {
  const parts = [];
  const files = Array.isArray(body.files) ? body.files : [];
  const maxBytes = (settings.maxFileMB || 15) * 1024 * 1024;
  let total = 0, imgs = 0, pdfs = 0;
  for (const f of files) {
    const mime = String(f && f.mime || "");
    const data = String(f && f.data || "");
    if (!/^(application\/pdf|image\/(png|jpeg|webp|heic|heif))$/.test(mime)) return { err: "bad_file" };
    if (!/^[A-Za-z0-9+/=]+$/.test(data)) return { err: "bad_file" };
    total += Math.floor(data.length * 3 / 4);
    if (mime === "application/pdf") pdfs++; else imgs++;
    parts.push({ inline_data: { mime_type: mime, data } });
  }
  if (pdfs > 3) return { err: "too_many" };
  if (imgs > (settings.maxImages || 10)) return { err: "too_many" };
  if (total > maxBytes) return { err: "too_big" };
  const text = clean(body.text, 60000);
  if (text) parts.push({ text: "المادة:\n" + text });
  return { parts, hasInput: parts.length > 0 };
}

// ---------- الاتصال بـ Gemini مع التنقل بين المفاتيح ----------
async function callGemini(env, settings, payload, day) {
  const keys = getKeys(env);
  if (!keys.length) return { err: "no_keys" };
  const models = settings.models;
  const order = [];
  const start = rr++ % keys.length;
  for (let i = 0; i < keys.length; i++) order.push((start + i) % keys.length);
  // المفاتيح الي ترتاح ننقلها للأخير
  const t = now();
  order.sort((a, b) => ((keyCooldown.get(a) || 0) > t) - ((keyCooldown.get(b) || 0) > t));

  let lastErr = "busy";
  const stats = [];
  for (const model of models) {
    let modelMissing = false;
    for (const k of order) {
      let r;
      try {
        r = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + encodeURIComponent(model) + ":streamGenerateContent?alt=sse", {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-goog-api-key": keys[k] },
          body: payload,
        });
      } catch (e) {
        stats.push([k, 0, "network"]);
        lastErr = "upstream";
        continue;
      }
      if (r.ok) {
        stats.push([k, 1, ""]);
        return { res: r, model, k, stats };
      }
      let msg = "";
      try { msg = (await r.text()).slice(0, 300); } catch (e) {}
      if (r.status === 404) { modelMissing = true; break; } // الموديل مو موجود → جرّب الموديل الجاي
      if (r.status === 429 || r.status === 503 || r.status === 500) {
        keyCooldown.set(k, now() + (r.status === 429 ? 60e3 : 15e3));
        stats.push([k, 0, r.status + ""]);
        lastErr = "busy";
        continue;
      }
      if (r.status === 403 || (r.status === 400 && /API key|API_KEY/i.test(msg))) {
        keyCooldown.set(k, now() + 10 * 60e3);
        stats.push([k, 0, "key " + r.status]);
        lastErr = "busy";
        continue;
      }
      // 400 بسبب الملف أو المحتوى → لا داعي نجرب بقية المفاتيح
      stats.push([k, 0, r.status + ""]);
      return { err: r.status === 400 ? "bad_input" : "upstream", detail: msg, stats };
    }
    if (!modelMissing && lastErr !== "busy") break;
  }
  return { err: lastErr, stats };
}

async function saveKeyStats(env, day, stats) {
  if (!stats || !stats.length) return;
  const t = now();
  await env.DB.batch(stats.map(([k, ok, err]) =>
    env.DB.prepare("INSERT INTO keystat(day,k,ok,fail,last_err,last_ts) VALUES(?,?,?,?,?,?) ON CONFLICT(day,k) DO UPDATE SET ok=ok+excluded.ok, fail=fail+excluded.fail, last_err=CASE WHEN excluded.last_err='' THEN keystat.last_err ELSE excluded.last_err END, last_ts=excluded.last_ts")
      .bind(day, k, ok ? 1 : 0, ok ? 0 : 1, err, t)
  ));
}

// ---------- المسارات ----------
async function handleMe(req, env, cors, u) {
  const day = dayKey();
  const settings = await getSettings(env);
  const row = await touchUser(env, u);
  const used = await usageToday(env, u.uid, day);
  return json({
    user: { uid: u.uid, email: u.email, name: row.name || u.name, dept: row.dept || "", verified: u.verified, banned: !!row.banned, admin: u.admin },
    limits: limitsFor(settings, row, u.admin),
    used,
    settings: { enabled: settings.enabled, announcement: settings.announcement, featuresOn: settings.featuresOn, maxFileMB: settings.maxFileMB, maxImages: settings.maxImages, requireVerified: settings.requireVerified },
    day,
  }, 200, cors);
}

async function handleProfile(req, env, cors, u) {
  const b = await req.json().catch(() => ({}));
  await touchUser(env, u);
  await env.DB.prepare("UPDATE users SET name=?, dept=? WHERE uid=?").bind(clean(b.name, 60), clean(b.dept, 60), u.uid).run();
  return json({ ok: true }, 200, cors);
}

async function handleRun(req, env, ctx, cors, u) {
  const t0 = now();
  const day = dayKey();
  const settings = await getSettings(env);
  let body;
  try { body = await req.json(); } catch (e) { return fail("bad_input", "الطلب مو صحيح", 400, cors); }
  const feature = String(body.feature || "");
  if (!FEATURES.includes(feature)) return fail("bad_input", "الخدمة مو موجودة", 400, cors);

  const row = await touchUser(env, u);
  if (!u.admin) {
    if (!settings.enabled) return fail("off", settings.announcement || "الموقع متوقف مؤقتاً للصيانة", 503, cors);
    if (!settings.featuresOn[feature]) return fail("feature_off", "هاي الخدمة متوقفة هسه", 403, cors);
    if (row.banned) return fail("banned", "حسابك موقوف", 403, cors);
    if (settings.requireVerified && !u.verified) return fail("verify", "لازم تفعّل إيميلك أول", 403, cors);
  }
  const lim = limitsFor(settings, row, u.admin);
  const used = await usageToday(env, u.uid, day);
  if (!u.admin) {
    if (used.total >= lim.total) return fail("limit", "خلصت محاولاتك لليوم", 429, cors);
    if ((used.by[feature] || 0) >= lim.per[feature]) return fail("limit_feature", "خلصت محاولات هاي الخدمة لليوم", 429, cors);
    const ip = req.headers.get("CF-Connecting-IP") || "0";
    const ipRow = await env.DB.prepare("SELECT n FROM ipuse WHERE ip=? AND day=?").bind(ip, day).first();
    if (ipRow && ipRow.n >= (settings.ipDaily || 80)) return fail("ip_limit", "وصلت الحد اليومي من هذا الجهاز/الشبكة", 429, cors);
  }

  const built = buildParts(body, settings);
  if (built.err === "too_big") return fail("too_big", "حجم الملفات أكبر من " + settings.maxFileMB + " ميگا", 413, cors);
  if (built.err === "too_many") return fail("too_many", "عدد الملفات أكثر من المسموح", 400, cors);
  if (built.err) return fail("bad_file", "نوع الملف مو مدعوم (PDF أو صور بس)", 400, cors);
  const o = body.opts || {};
  const needsInput = !(feature === "research" && clean(o.topic, 400)) && !(feature === "explain" && clean(o.question, 1000)) && !(feature === "solve" && clean(o.question, 1000));
  if (!built.hasInput && needsInput) return fail("bad_input", "ارفع ملف أو اكتب نص أول", 400, cors);

  const { sys, task, cfg } = buildPrompt(feature, body);
  const payload = JSON.stringify({
    systemInstruction: { parts: [{ text: sys }] },
    contents: [{ role: "user", parts: [...built.parts, { text: task }] }],
    generationConfig: cfg,
  });

  const g = await callGemini(env, settings, payload, day);
  ctx.waitUntil(saveKeyStats(env, day, g.stats).catch(() => {}));
  if (g.err) {
    ctx.waitUntil(env.DB.prepare("INSERT INTO runs(uid,day,feature,ts,ok,ms,tokens,model,k,err) VALUES(?,?,?,?,0,?,0,'',-1,?)").bind(u.uid, day, feature, t0, now() - t0, g.err).run().catch(() => {}));
    if (g.err === "no_keys") return fail("no_keys", "ماكو مفاتيح مضافة بالسيرفر", 500, cors);
    if (g.err === "bad_input") return fail("bad_input", "Gemini ما گدر يقرا الملف، جرّب ملف ثاني أو صور أوضح", 400, cors);
    return fail("busy", "الضغط عالي هسه، جرّب بعد دقيقة", 503, cors);
  }

  // الطلب نجح → نحسب المحاولة
  const ip = req.headers.get("CF-Connecting-IP") || "0";
  await env.DB.batch([
    env.DB.prepare("INSERT INTO usage(uid,day,feature,n) VALUES(?,?,?,1) ON CONFLICT(uid,day,feature) DO UPDATE SET n=n+1").bind(u.uid, day, feature),
    env.DB.prepare("INSERT INTO ipuse(ip,day,n) VALUES(?,?,1) ON CONFLICT(ip,day) DO UPDATE SET n=n+1").bind(ip, day),
    env.DB.prepare("UPDATE users SET total=total+1 WHERE uid=?").bind(u.uid),
  ]);

  // نمرر البث كما هو ونلقط عدد التوكنات بالنهاية
  let tail = "";
  const dec = new TextDecoder();
  const ts = new TransformStream({
    transform(chunk, ctrl) {
      tail = (tail + dec.decode(chunk, { stream: true })).slice(-4000);
      ctrl.enqueue(chunk);
    },
    flush() {
      const m = tail.match(/"totalTokenCount"\s*:\s*(\d+)/g);
      const tokens = m ? +m[m.length - 1].replace(/\D/g, "") : 0;
      ctx.waitUntil(env.DB.prepare("INSERT INTO runs(uid,day,feature,ts,ok,ms,tokens,model,k,err) VALUES(?,?,?,?,1,?,?,?,?,'')").bind(u.uid, day, feature, t0, now() - t0, tokens, g.model, g.k).run().catch(() => {}));
    },
  });
  return new Response(g.res.body.pipeThrough(ts), {
    status: 200,
    headers: {
      ...cors,
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache",
      "X-Used": String(used.total + 1),
      "X-Limit": String(lim.total),
      "X-Feature-Used": String((used.by[feature] || 0) + 1),
      "X-Feature-Limit": String(lim.per[feature]),
    },
  });
}

// ---------- الأدمن ----------
async function adminOverview(env, cors) {
  const day = dayKey();
  const since = dayKey(now() - 13 * 86400e3);
  const keys = getKeys(env);
  const [today, feats, series, keyst, users, newUsers, top, errs] = await Promise.all([
    env.DB.prepare("SELECT COUNT(*) c, SUM(ok) okc, COUNT(DISTINCT uid) u, SUM(tokens) tk, AVG(CASE WHEN ok=1 THEN ms END) ms FROM runs WHERE day=?").bind(day).first(),
    env.DB.prepare("SELECT feature, COUNT(*) c FROM runs WHERE day=? AND ok=1 GROUP BY feature").bind(day).all(),
    env.DB.prepare("SELECT day, COUNT(*) c, COUNT(DISTINCT uid) u, SUM(tokens) tk FROM runs WHERE day>=? AND ok=1 GROUP BY day ORDER BY day").bind(since).all(),
    env.DB.prepare("SELECT k, ok, fail, last_err, last_ts FROM keystat WHERE day=?").bind(day).all(),
    env.DB.prepare("SELECT COUNT(*) c FROM users").first(),
    env.DB.prepare("SELECT COUNT(*) c FROM users WHERE created>=?").bind(now() - 86400e3).first(),
    env.DB.prepare("SELECT u.uid, u.email, u.name, u.dept, SUM(g.n) n FROM usage g JOIN users u ON u.uid=g.uid WHERE g.day=? GROUP BY g.uid ORDER BY n DESC LIMIT 8").bind(day).all(),
    env.DB.prepare("SELECT err, COUNT(*) c FROM runs WHERE day=? AND ok=0 GROUP BY err").bind(day).all(),
  ]);
  const ks = {};
  for (const r of keyst.results || []) ks[r.k] = r;
  const t = now();
  return json({
    day,
    today: { runs: today.okc || 0, failed: (today.c || 0) - (today.okc || 0), users: today.u || 0, tokens: today.tk || 0, avgMs: Math.round(today.ms || 0) },
    features: Object.fromEntries((feats.results || []).map((r) => [r.feature, r.c])),
    series: series.results || [],
    keys: keys.map((k, i) => ({ i, mask: maskKey(k), ok: (ks[i] && ks[i].ok) || 0, fail: (ks[i] && ks[i].fail) || 0, lastErr: (ks[i] && ks[i].last_err) || "", resting: (keyCooldown.get(i) || 0) > t })),
    users: { total: users.c || 0, new24h: newUsers.c || 0 },
    top: top.results || [],
    errors: errs.results || [],
  }, 200, cors);
}

async function adminUsers(req, env, cors) {
  const url = new URL(req.url);
  const q = clean(url.searchParams.get("q"), 80).trim();
  const off = clampInt(url.searchParams.get("off"), 0, 1e6, 0);
  const day = dayKey();
  const like = "%" + q + "%";
  const r = await env.DB.prepare(
    "SELECT u.*, (SELECT SUM(n) FROM usage g WHERE g.uid=u.uid AND g.day=?) today FROM users u " +
    (q ? "WHERE u.email LIKE ? OR u.name LIKE ? OR u.dept LIKE ? " : "") +
    "ORDER BY u.last_seen DESC LIMIT 50 OFFSET ?"
  ).bind(...(q ? [day, like, like, like, off] : [day, off])).all();
  return json({ users: r.results || [] }, 200, cors);
}

async function adminUser(req, env, cors) {
  const b = await req.json().catch(() => ({}));
  const uid = clean(b.uid, 128);
  if (!uid) return fail("bad_input", "", 400, cors);
  if (b.resetToday) await env.DB.prepare("DELETE FROM usage WHERE uid=? AND day=?").bind(uid, dayKey()).run();
  await env.DB.prepare("UPDATE users SET banned=COALESCE(?,banned), bonus=COALESCE(?,bonus), note=COALESCE(?,note) WHERE uid=?")
    .bind(b.banned == null ? null : (b.banned ? 1 : 0), b.bonus == null ? null : clampInt(b.bonus, -100, 1000, 0), b.note == null ? null : clean(b.note, 200), uid).run();
  return json({ ok: true }, 200, cors);
}

async function adminSettings(req, env, cors) {
  const b = await req.json().catch(() => ({}));
  const cur = await getSettings(env, true);
  const s = {
    enabled: b.enabled == null ? cur.enabled : !!b.enabled,
    announcement: b.announcement == null ? cur.announcement : clean(b.announcement, 400),
    requireVerified: b.requireVerified == null ? cur.requireVerified : !!b.requireVerified,
    dailyTotal: b.dailyTotal == null ? cur.dailyTotal : clampInt(b.dailyTotal, 0, 1000, cur.dailyTotal),
    limits: { ...cur.limits },
    featuresOn: { ...cur.featuresOn },
    maxFileMB: b.maxFileMB == null ? cur.maxFileMB : clampInt(b.maxFileMB, 1, 18, cur.maxFileMB),
    maxImages: b.maxImages == null ? cur.maxImages : clampInt(b.maxImages, 1, 20, cur.maxImages),
    ipDaily: b.ipDaily == null ? cur.ipDaily : clampInt(b.ipDaily, 1, 100000, cur.ipDaily),
    models: Array.isArray(b.models) ? b.models.map((m) => clean(m, 60).trim()).filter((m) => /^[\w.\-]+$/.test(m)).slice(0, 6) : cur.models,
  };
  for (const f of FEATURES) {
    if (b.limits && b.limits[f] != null) s.limits[f] = clampInt(b.limits[f], 0, 1000, cur.limits[f]);
    if (b.featuresOn && b.featuresOn[f] != null) s.featuresOn[f] = !!b.featuresOn[f];
  }
  if (!s.models.length) s.models = DEFAULT_SETTINGS.models;
  await env.DB.prepare("INSERT INTO settings(k,v) VALUES('main',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify(s)).run();
  settingsCache = { v: null, exp: 0 };
  return json({ ok: true, settings: s }, 200, cors);
}

// ---------- نقطة الدخول ----------
export default {
  async fetch(req, env, ctx) {
    const cors = corsHeaders(req, env);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "");
    try {
      if (path === "" || path === "/" || path === "/api/ping") return json({ ok: true, app: "AM STUDY", keys: getKeys(env).length }, 200, cors);
      if (!env.DB) return fail("no_db", "قاعدة D1 مو مربوطة (لازم اسم الربط DB)", 500, cors);
      if (!env.FIREBASE_PROJECT_ID) return fail("no_project", "FIREBASE_PROJECT_ID مو مضاف", 500, cors);
      await ensureSchema(env);
      const u = await auth(req, env);
      if (!u) return fail("auth", "سجّل دخول من جديد", 401, cors);

      if (path === "/api/me" && req.method === "GET") return await handleMe(req, env, cors, u);
      if (path === "/api/profile" && req.method === "POST") return await handleProfile(req, env, cors, u);
      if (path === "/api/run" && req.method === "POST") return await handleRun(req, env, ctx, cors, u);

      if (path.startsWith("/api/admin/")) {
        if (!u.admin) return fail("forbidden", "مو مسموح", 403, cors);
        if (path === "/api/admin/overview") return await adminOverview(env, cors);
        if (path === "/api/admin/users") return await adminUsers(req, env, cors);
        if (path === "/api/admin/user" && req.method === "POST") return await adminUser(req, env, cors);
        if (path === "/api/admin/settings" && req.method === "GET") return json({ settings: await getSettings(env, true), keys: getKeys(env).length }, 200, cors);
        if (path === "/api/admin/settings" && req.method === "POST") return await adminSettings(req, env, cors);
      }
      return fail("not_found", "", 404, cors);
    } catch (e) {
      return fail("server", "صار خطأ بالسيرفر: " + (e && e.message || e), 500, cors);
    }
  },
};

// للاختبار فقط
export const _test = { buildPrompt, buildParts, dayKey, limitsFor, verifyFirebaseToken, DEFAULT_SETTINGS };
