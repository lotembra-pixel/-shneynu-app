'use strict';
// ════════════════════════════════════════════════════════════════════════════
// שנינו — שרת API (Express + Firebase Admin) · לטם מחוליה, 2026
//
// עקרונות:
//  • אין הרשמה עצמית. רק המנהלת (ADMIN_EMAIL) פותחת חשבונות לאמהות.
//  • בן/בת זוג נרשמים רק עם קוד הזמנה של אמא, והאמא מאשרת.
//  • כניסה ממכשיר חדש מנתקת את המכשיר הקודם.
//  • החשבון פעיל עד 3 חודשים אחרי תאריך הלידה.
//  • מידע רפואי לא נשמר בשרת — רק בטלפון של המשתמשת.
//    בשרת נשמרים רק: שם, אימייל, תאריך לידה משוער, מספר עוברים, חיבור לשותף.
// ════════════════════════════════════════════════════════════════════════════
const express   = require('express');
const admin     = require('firebase-admin');
const rateLimit = require('express-rate-limit');
const crypto    = require('crypto');

const app = express();
app.set('trust proxy', 1);                       // Vercel עובד מאחורי proxy
app.use(express.json({ limit: '100kb' }));

// ── Firebase Admin init ─────────────────────────────────────────────────────
if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert({
      projectId:   process.env.FIREBASE_PROJECT_ID,
      clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
      privateKey:  (process.env.FIREBASE_PRIVATE_KEY || '').replace(/\\n/g, '\n'),
    }),
  });
}
const db   = admin.firestore();
const auth = admin.auth();
const TS   = () => admin.firestore.FieldValue.serverTimestamp();
const DEL  = () => admin.firestore.FieldValue.delete();
const userRef = uid => db.collection('users').doc(uid);

const ADMIN_EMAILS = (process.env.ADMIN_EMAIL || '').toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
const isAdminEmail = email => !!email && ADMIN_EMAILS.includes(String(email).toLowerCase());

const DAY = 864e5;
const ACCESS_AFTER_DUE_DAYS = 92;                // ~3 חודשים אחרי הלידה

// ── Rate limiting ───────────────────────────────────────────────────────────
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, max: 300, standardHeaders: true, legacyHeaders: false }));
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, max: 30 }));

// ── CORS (same-origin on Vercel; needed only for local dev) ─────────────────
app.use((req, res, next) => {
  if (process.env.ALLOWED_ORIGIN) res.setHeader('Access-Control-Allow-Origin', process.env.ALLOWED_ORIGIN);
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// ── Helpers ─────────────────────────────────────────────────────────────────
const str = (v, max = 200) => (typeof v === 'string' ? v.trim().slice(0, max) : undefined);
const isDate = v => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v);
const isEmail = v => typeof v === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const dateMs = iso => { const [y, m, d] = iso.split('-').map(Number); return Date.UTC(y, m - 1, d); };
const isoOf = ms => new Date(ms).toISOString().slice(0, 10);

// סיסמה קריאה: בלי 0/O ו-1/l שמתבלבלים
const PW_ABC = 'abcdefghjkmnpqrstuvwxyz23456789';
const newPassword = () => Array.from(crypto.randomBytes(8), b => PW_ABC[b % PW_ABC.length]).join('');

// עד מתי החשבון פעיל (ISO). null = עוד לא נקבע תאריך לידה → פעיל.
// lockedDue = תאריך הלידה הראשון שהוזן. אפשר לעדכן תאריך, אבל התוקף לא יזוז יותר מ-30 יום קדימה.
function accessEnd(u) {
  if (u.accessUntil) return u.accessUntil;                      // הארכה ידנית של המנהלת
  const due = u.dueDate && isDate(u.dueDate) ? dateMs(u.dueDate) : null;
  if (!due) return null;
  const locked = u.lockedDue && isDate(u.lockedDue) ? dateMs(u.lockedDue) : due;
  return isoOf(Math.min(due, locked + 30 * DAY) + ACCESS_AFTER_DUE_DAYS * DAY);
}
const isExpired = u => { const e = accessEnd(u); return !!e && dateMs(e) + DAY < Date.now(); };

// בודק אם לחשבון מותר להשתמש באפליקציה. מחזיר הודעת שגיאה או null.
async function accessProblem(uid, email, data) {
  if (isAdminEmail(email)) return null;
  const u = data || (await userRef(uid).get()).data() || {};
  if (u.disabled) return { status: 403, code: 'DISABLED', error: 'החשבון הושהה. לפרטים — פני ללטם.' };
  if (u.role === 'partner') {
    if (!u.partnerUid) return null;                               // עוד לא מחובר — יכול רק להמתין לאישור
    const mom = (await userRef(u.partnerUid).get()).data() || {};
    if (mom.disabled || isExpired(mom)) return { status: 403, code: 'EXPIRED', error: 'תקופת השימוש באפליקציה הסתיימה 💛' };
    return null;
  }
  if (isExpired(u)) return { status: 403, code: 'EXPIRED', error: 'תקופת השימוש באפליקציה הסתיימה 💛' };
  return null;
}

async function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  const token  = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'נדרשת התחברות' });
  try {
    req.user = await auth.verifyIdToken(token, true);          // true = בודק גם ניתוק ממכשיר אחר
  } catch (e) {
    if (e.code === 'auth/id-token-revoked')
      return res.status(401).json({ error: 'נכנסו לחשבון הזה ממכשיר אחר', code: 'REVOKED' });
    if (e.code === 'auth/user-disabled')
      return res.status(403).json({ error: 'החשבון הושהה', code: 'DISABLED' });
    return res.status(401).json({ error: 'החיבור פג — מתחברים מחדש' });
  }
  try {
    const snap = await userRef(req.user.uid).get();
    req.profile = snap.exists ? snap.data() : {};
    req.isAdmin = isAdminEmail(req.user.email);
    const p = await accessProblem(req.user.uid, req.user.email, req.profile);
    if (p) return res.status(p.status).json({ error: p.error, code: p.code });
    next();
  } catch {
    res.status(500).json({ error: 'שגיאת שרת' });
  }
}

function adminOnly(req, res, next) {
  if (!req.isAdmin) return res.status(403).json({ error: 'אין הרשאה' });
  next();
}

const AUTH_MSGS = {
  WRONG_PASSWORD:              'הסיסמה שגויה',
  EMAIL_NOT_FOUND:             'לא נמצא חשבון עם האימייל הזה',
  INVALID_EMAIL:               'כתובת האימייל אינה תקינה',
  INVALID_LOGIN_CREDENTIALS:   'אימייל או סיסמה שגויים',
  USER_DISABLED:               'החשבון הושהה. לפרטים — פני ללטם.',
  TOO_MANY_ATTEMPTS_TRY_LATER: 'יותר מדי ניסיונות — נסי שוב בעוד כמה דקות',
};

async function signInWithPassword(email, password) {
  const r = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${process.env.FIREBASE_API_KEY}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password, returnSecureToken: true }),
  });
  const data = await r.json();
  if (!r.ok) {
    const code = (data.error?.message || '').split(' : ')[0];
    throw new Error(AUTH_MSGS[code] || 'אימייל או סיסמה שגויים');
  }
  return data;
}

// ════════════════════════════════════════════════════════════════════════════
// AUTH
// ════════════════════════════════════════════════════════════════════════════

// כניסה. מכשיר אחד בלבד: כל כניסה מנתקת את כל המכשירים האחרים (חוץ מהמנהלת).
app.post('/api/auth/login', async (req, res) => {
  const email = str(req.body.email, 200);
  const password = typeof req.body.password === 'string' ? req.body.password.slice(0, 128) : '';
  if (!email || !password) return res.status(400).json({ error: 'נא למלא אימייל וסיסמה' });
  try {
    let t = await signInWithPassword(email, password);             // קודם מוודאים שהסיסמה נכונה
    const uid = t.localId;
    const p = await accessProblem(uid, email);
    if (p) return res.status(p.status).json({ error: p.error, code: p.code });
    if (!isAdminEmail(email)) {
      await auth.revokeRefreshTokens(uid);                          // מנתק את המכשיר הקודם
      await new Promise(r => setTimeout(r, 1100));                  // הניתוק נמדד בשניות — מחכים שנייה
      t = await signInWithPassword(email, password);                // טוקן חדש, אחרי הניתוק
    }
    userRef(uid).set({ lastLoginAt: TS() }, { merge: true }).catch(() => {});
    res.json({ token: t.idToken, refreshToken: t.refreshToken, uid });
  } catch (e) {
    res.status(401).json({ error: e.message || 'אימייל או סיסמה שגויים' });
  }
});

// הרשמת בן/בת זוג — רק עם קוד הזמנה תקף של אמא. אחרי ההרשמה האמא מאשרת.
app.post('/api/auth/register-partner', async (req, res) => {
  const code = (str(req.body.code, 30) || '').toUpperCase().replace(/[^A-Z0-9]/g, ''); // מנקה רווחים ותווים מיותרים
  const name = str(req.body.name, 100), email = str(req.body.email, 200);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!code) return res.status(400).json({ error: 'נא להזין את קוד ההזמנה' });
  if (!name) return res.status(400).json({ error: 'נא להזין שם' });
  if (!isEmail(email)) return res.status(400).json({ error: 'כתובת אימייל לא תקינה' });
  if (password.length < 6 || password.length > 128) return res.status(400).json({ error: 'סיסמה של 6 תווים לפחות' });
  try {
    const c = await db.collection('partnerCodes').doc(code).get();
    if (!c.exists || c.data().expiresAt < Date.now()) return res.status(400).json({ error: 'הקוד לא תקין או שפג תוקפו — בקשו ממנה קוד חדש' });
    const { ownerUid, ownerName } = c.data();
    const mom = (await userRef(ownerUid).get()).data() || {};
    if (mom.partnerUid) return res.status(400).json({ error: 'לחשבון הזה כבר מחובר/ת שותף/ה' });
    if (mom.disabled || isExpired(mom)) return res.status(400).json({ error: 'החשבון של בת הזוג לא פעיל' });

    let u;
    try { u = await auth.createUser({ email, password, displayName: name }); }
    catch (e) {
      const msgs = { 'auth/email-already-exists': 'האימייל כבר רשום — היכנס/י עם הסיסמה שלך', 'auth/invalid-email': 'כתובת האימייל אינה תקינה' };
      return res.status(400).json({ error: msgs[e.code] || 'שגיאה ביצירת החשבון' });
    }
    await userRef(u.uid).set({ fullName: name, email, role: 'partner', pendingWith: ownerUid, pendingWithName: ownerName || '', createdAt: TS() });
    await userRef(ownerUid).set({ pendingPartner: { uid: u.uid, name, email, at: Date.now() } }, { merge: true });
    await db.collection('partnerCodes').doc(code).delete().catch(() => {});
    await userRef(ownerUid).set({ inviteCode: DEL() }, { merge: true });
    const t = await signInWithPassword(email, password);
    res.json({ token: t.idToken, refreshToken: t.refreshToken, uid: u.uid });
  } catch {
    res.status(500).json({ error: 'שגיאה בהרשמה' });
  }
});

// חידוש חיבור — הטוקן של Firebase פג אחרי שעה. אם נכנסו ממכשיר אחר — החידוש נכשל.
app.post('/api/auth/refresh', async (req, res) => {
  const rt = str(req.body.refreshToken, 2000);
  if (!rt) return res.status(400).json({ error: 'חסר טוקן' });
  try {
    const r = await fetch(`https://securetoken.googleapis.com/v1/token?key=${process.env.FIREBASE_API_KEY}`, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt }).toString(),
    });
    const d = await r.json();
    if (!r.ok) {
      const m = d.error?.message || '';
      if (m.includes('TOKEN_EXPIRED')) return res.status(401).json({ error: 'נכנסו לחשבון הזה ממכשיר אחר', code: 'REVOKED' });
      if (m.includes('USER_DISABLED')) return res.status(403).json({ error: 'החשבון הושהה', code: 'DISABLED' });
      return res.status(401).json({ error: 'החיבור פג — מתחברים מחדש' });
    }
    res.json({ token: d.id_token, refreshToken: d.refresh_token });
  } catch {
    res.status(500).json({ error: 'שגיאת שרת' });
  }
});

// ════════════════════════════════════════════════════════════════════════════
// PROFILE — רק מה שחייב להיות בשרת. כל השאר נשמר בטלפון.
// ════════════════════════════════════════════════════════════════════════════
app.get('/api/profile', authenticate, (req, res) => {
  const d = { ...req.profile };
  ['createdAt', 'updatedAt', 'lastLoginAt', 'lockedDue', 'accessUntil', 'termsAcceptedAt', 'marketingAt'].forEach(k => delete d[k]);
  res.json({ ...d, uid: req.user.uid, email: req.user.email, isAdmin: req.isAdmin, accessEnd: accessEnd(req.profile) });
});

app.put('/api/profile', authenticate, async (req, res) => {
  const pub = {};
  const name = str(req.body.fullName, 100);
  if (req.body.fullName !== undefined) { if (!name) return res.status(400).json({ error: 'נא להזין שם' }); pub.fullName = name; }
  if (req.body.babies !== undefined) pub.babies = str(String(req.body.babies), 30) || '';
  if (req.body.dueDate !== undefined) {
    const v = req.body.dueDate;
    if (v && !isDate(v)) return res.status(400).json({ error: 'תאריך לא תקין' });
    if (v) {
      const diff = (dateMs(v) - Date.now()) / DAY;
      if (diff > 290 || diff < -60) return res.status(400).json({ error: 'תאריך הלידה לא נראה הגיוני' });
      if (!req.profile.lockedDue) pub.lockedDue = v;
    }
    pub.dueDate = v || '';
  }
  if (req.body.onboarded === true) pub.onboarded = true;
  // אישור תנאי שימוש ומדיניות פרטיות — נשמרים גרסה ותאריך, כהוכחה להסכמה
  // הסכמה לדיוור (לא חובה). נשמר גם מתי — כדי להוכיח הסכמה, ולאפשר הסרה בכל עת.
  if (req.body.marketing !== undefined) { pub.marketingOptIn = req.body.marketing === true; pub.marketingAt = TS(); }
  if (req.body.acceptTerms !== undefined) {
    const v = str(String(req.body.acceptTerms), 20);
    if (!v) return res.status(400).json({ error: 'גרסה לא תקינה' });
    pub.termsVersion = v; pub.termsAcceptedAt = TS();
  }
  try {
    await userRef(req.user.uid).set({ ...pub, updatedAt: TS() }, { merge: true });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'שגיאה בשמירה' });
  }
});

// ════════════════════════════════════════════════════════════════════════════
// PARTNER — קוד הזמנה + אישור של האמא.
// ════════════════════════════════════════════════════════════════════════════
const CODE_ABC = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const newCode = () => Array.from(crypto.randomBytes(6), b => CODE_ABC[b % CODE_ABC.length]).join('');

// האמא יוצרת קוד (תקף 7 ימים) ושולחת לשותף בוואטסאפ
app.post('/api/partner/code', authenticate, async (req, res) => {
  try {
    const me = req.profile;
    if (me.role === 'partner') return res.status(400).json({ error: 'רק חשבון של אמא יכול להזמין' });
    if (me.partnerUid) return res.status(400).json({ error: 'כבר מחובר/ת שותף/ה' });
    if (me.inviteCode) await db.collection('partnerCodes').doc(me.inviteCode).delete().catch(() => {});
    const code = newCode();
    await db.collection('partnerCodes').doc(code).set({
      ownerUid: req.user.uid, ownerName: me.fullName || '',
      expiresAt: Date.now() + 7 * 24 * 3600 * 1000,
    });
    await userRef(req.user.uid).set({ inviteCode: code }, { merge: true });
    res.json({ code });
  } catch {
    res.status(500).json({ error: 'שגיאה ביצירת קוד' });
  }
});

// האמא מאשרת או דוחה. בדחייה — חשבון השותף נמחק (הוא נוצר רק בשביל החיבור הזה).
app.post('/api/partner/respond', authenticate, async (req, res) => {
  try {
    const meRef = userRef(req.user.uid);
    const me = req.profile;
    const p = me.pendingPartner;
    if (!p) return res.status(400).json({ error: 'אין בקשה ממתינה' });
    if (req.body.approve === true) {
      await meRef.set({ partnerUid: p.uid, partnerName: p.name, pendingPartner: DEL() }, { merge: true });
      await userRef(p.uid).set({ partnerUid: req.user.uid, partnerName: me.fullName || '', pendingWith: DEL(), pendingWithName: DEL() }, { merge: true });
    } else {
      await meRef.set({ pendingPartner: DEL() }, { merge: true });
      await userRef(p.uid).delete().catch(() => {});
      await auth.deleteUser(p.uid).catch(() => {});
    }
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'שגיאה' });
  }
});

// ניתוק — כל אחד מהצדדים יכול. חשבון השותף נמחק, ואפשר להזמין מחדש.
app.post('/api/partner/unlink', authenticate, async (req, res) => {
  try {
    const me = req.profile;
    const momUid = me.role === 'partner' ? me.partnerUid : req.user.uid;
    const partnerUid = me.role === 'partner' ? req.user.uid : me.partnerUid;
    if (momUid) await userRef(momUid).set({ partnerUid: DEL(), partnerName: DEL() }, { merge: true });
    if (partnerUid) {
      await userRef(partnerUid).delete().catch(() => {});
      await auth.deleteUser(partnerUid).catch(() => {});
    }
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'שגיאה' });
  }
});

// השותף רואה רק מידע כללי: שם, תאריך לידה, מספר עוברים.
app.get('/api/partner/data', authenticate, async (req, res) => {
  try {
    const me = req.profile;
    if (me.role !== 'partner' || !me.partnerUid) return res.json({ mom: null });
    const mom = (await userRef(me.partnerUid).get()).data() || {};
    if (mom.partnerUid !== req.user.uid) return res.json({ mom: null });   // החיבור חייב להיות דו-כיווני
    res.json({ mom: { fullName: mom.fullName || '', dueDate: mom.dueDate || '', babies: mom.babies || '' } });
  } catch {
    res.status(500).json({ error: 'שגיאה' });
  }
});

// ════════════════════════════════════════════════════════════════════════════
// טינדר שמות — כל אחד מסמן שמות שהוא אוהב. התאמה = שם ששניהם אהבו.
// (שמות לתינוק אינם מידע רפואי, ולכן נשמרים בשרת כדי שיהיה אפשר להתאים בין שני טלפונים.)
// ════════════════════════════════════════════════════════════════════════════
const NAME_MAX = 40;
const cleanName = v => (typeof v === 'string' ? v.trim().slice(0, NAME_MAX) : '');

// השותף/ה המחובר/ת — רק אם החיבור דו-כיווני
async function linkedPartner(uid, me) {
  if (!me.partnerUid) return null;
  const other = (await userRef(me.partnerUid).get()).data();
  return other && other.partnerUid === uid ? other : null;
}

app.get('/api/names', authenticate, async (req, res) => {
  try {
    const me = req.profile;
    const other = await linkedPartner(req.user.uid, me);
    const mine = me.nameLikes || [], theirs = other ? (other.nameLikes || []) : [];
    res.json({
      likes: mine, nos: me.nameNos || [],
      partner: other ? (other.fullName || '').split(' ')[0] : null,
      matches: mine.filter(n => theirs.includes(n)),
    });
  } catch {
    res.status(500).json({ error: 'שגיאה' });
  }
});

// vote: 'like' | 'no' | 'clear'
app.post('/api/names', authenticate, async (req, res) => {
  const name = cleanName(req.body.name), vote = req.body.vote;
  if (!name || !['like', 'no', 'clear'].includes(vote)) return res.status(400).json({ error: 'בקשה לא תקינה' });
  try {
    const me = req.profile;
    let likes = (me.nameLikes || []).filter(n => n !== name);
    let nos = (me.nameNos || []).filter(n => n !== name);
    if (vote === 'like') likes.push(name);
    if (vote === 'no') nos.push(name);
    if (likes.length > 600 || nos.length > 1500) return res.status(400).json({ error: 'יותר מדי שמות' });
    await userRef(req.user.uid).set({ nameLikes: likes, nameNos: nos }, { merge: true });
    let match = false;
    if (vote === 'like') {
      const other = await linkedPartner(req.user.uid, me);
      match = !!other && (other.nameLikes || []).includes(name);
    }
    res.json({ ok: true, match });
  } catch {
    res.status(500).json({ error: 'שגיאה בשמירה' });
  }
});

// ════════════════════════════════════════════════════════════════════════════
// ADMIN — רק לטם. פתיחת חשבונות, איפוס סיסמה, השהיה, הארכה, מחיקה.
// ════════════════════════════════════════════════════════════════════════════
const adminView = (uid, u) => ({
  uid, fullName: u.fullName || '', email: u.email || '', phone: u.phone || '',
  dueDate: u.dueDate || '', accessEnd: accessEnd(u), expired: isExpired(u), disabled: !!u.disabled,
  partnerName: u.partnerName || '', note: u.adminNote || '', marketing: !!u.marketingOptIn,
  createdAt: u.createdAt?.toMillis ? u.createdAt.toMillis() : null,
  lastLoginAt: u.lastLoginAt?.toMillis ? u.lastLoginAt.toMillis() : null,
});

app.get('/api/admin/users', authenticate, adminOnly, async (req, res) => {
  try {
    const snap = await db.collection('users').where('role', '==', 'mom').get();
    const list = snap.docs.map(d => adminView(d.id, d.data())).filter(u => !isAdminEmail(u.email));
    list.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
    res.json(list);
  } catch {
    res.status(500).json({ error: 'שגיאה בטעינת הרשימה' });
  }
});

app.post('/api/admin/users', authenticate, adminOnly, async (req, res) => {
  const name = str(req.body.name, 100), email = str(req.body.email, 200)?.toLowerCase();
  const phone = (str(req.body.phone, 20) || '').replace(/[^\d+]/g, '');
  const note = str(req.body.note, 300) || '';
  if (!name) return res.status(400).json({ error: 'נא להזין שם' });
  if (!isEmail(email)) return res.status(400).json({ error: 'כתובת אימייל לא תקינה' });
  const password = newPassword();
  try {
    const u = await auth.createUser({ email, password, displayName: name });
    await userRef(u.uid).set({ fullName: name, email, phone, adminNote: note, role: 'mom', createdAt: TS() });
    res.json({ ok: true, uid: u.uid, password });
  } catch (e) {
    const msgs = { 'auth/email-already-exists': 'האימייל הזה כבר רשום', 'auth/invalid-email': 'כתובת האימייל אינה תקינה' };
    res.status(400).json({ error: msgs[e.code] || 'שגיאה ביצירת החשבון' });
  }
});

const uidParam = req => String(req.params.uid || '').slice(0, 128);

// סיסמה חדשה + ניתוק מכל המכשירים
app.post('/api/admin/users/:uid/reset', authenticate, adminOnly, async (req, res) => {
  const password = newPassword();
  try {
    await auth.updateUser(uidParam(req), { password });
    await auth.revokeRefreshTokens(uidParam(req));
    res.json({ ok: true, password });
  } catch {
    res.status(400).json({ error: 'שגיאה באיפוס' });
  }
});

// השהיה / החזרה (גם השותף המחובר נחסם אוטומטית)
app.post('/api/admin/users/:uid/disable', authenticate, adminOnly, async (req, res) => {
  const disabled = req.body.disabled === true;
  try {
    await auth.updateUser(uidParam(req), { disabled });
    if (disabled) await auth.revokeRefreshTokens(uidParam(req));
    await userRef(uidParam(req)).set({ disabled }, { merge: true });
    res.json({ ok: true });
  } catch {
    res.status(400).json({ error: 'שגיאה' });
  }
});

// הארכה בימים, מהיום או מסוף התוקף (המאוחר מביניהם)
app.post('/api/admin/users/:uid/extend', authenticate, adminOnly, async (req, res) => {
  const days = Math.max(1, Math.min(730, parseInt(req.body.days) || 0));
  try {
    const u = (await userRef(uidParam(req)).get()).data();
    if (!u) return res.status(404).json({ error: 'לא נמצא' });
    const end = accessEnd(u);
    const from = Math.max(Date.now(), end ? dateMs(end) : 0);
    const accessUntil = isoOf(from + days * DAY);
    await userRef(uidParam(req)).set({ accessUntil }, { merge: true });
    res.json({ ok: true, accessEnd: accessUntil });
  } catch {
    res.status(400).json({ error: 'שגיאה' });
  }
});

// מחיקה מלאה (למשל בהחזר כספי) — גם של השותף המחובר
app.delete('/api/admin/users/:uid', authenticate, adminOnly, async (req, res) => {
  const uid = uidParam(req);
  try {
    const u = (await userRef(uid).get()).data() || {};
    for (const p of [u.partnerUid, u.pendingPartner?.uid].filter(Boolean)) {
      await userRef(p).delete().catch(() => {});
      await auth.deleteUser(p).catch(() => {});
    }
    if (u.inviteCode) await db.collection('partnerCodes').doc(u.inviteCode).delete().catch(() => {});
    await userRef(uid).delete();
    await auth.deleteUser(uid).catch(() => {});
    res.json({ ok: true });
  } catch {
    res.status(400).json({ error: 'שגיאה במחיקה' });
  }
});

// ── Health / 404 ────────────────────────────────────────────────────────────
app.get('/api/health', (_req, res) => res.json({ ok: true }));
app.use('/api', (_req, res) => res.status(404).json({ error: 'נתיב לא נמצא' }));

module.exports = app;
if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log(`🚀 Server on http://localhost:${PORT}`));
}
