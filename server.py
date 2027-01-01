"""Qardaşlar Meyvəli — nisyə, kassa, hesabat serveri.
Məlumat: data/qm.db (SQLite). Heç nə silinmir: səhv yazı "ləğv" olunur, kim/nə vaxt saxlanır.
Hər gün avtomatik nüsxə: data/backups/qm_YYYYMMDD.db (+ QM_TG_TOKEN/QM_TG_CHAT varsa Telegram-a).
İşə sal:  python server.py   →  http://localhost:8790"""
import re, os, sys, math, json, time, sqlite3, contextlib, secrets, hashlib, threading, tempfile, subprocess, html, datetime, calendar, urllib.request, uuid
if sys.stdout: sys.stdout.reconfigure(encoding="utf-8")
from fastapi import FastAPI, Request, UploadFile, File, HTTPException, Body
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
import uvicorn

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("QM_DATA", os.path.join(HERE, "data")); os.makedirs(os.path.join(DATA, "backups"), exist_ok=True)
DB = os.path.join(DATA, "qm.db"); PORT = int(os.environ.get("QM_PORT", "8790"))
SHOP = "Qardaşlar Meyvəli"; SHOP_TEL = os.environ.get("QM_SHOP_TEL", "")
TZ = datetime.timezone(datetime.timedelta(hours=4))  # Bakı
lock = threading.Lock()
MAINT = os.environ.get("QM_MAINT", "/run/qardaslar-texniki")   # bu fayl varsa, tətbiqdə "texniki işlər" yazısı görünür
IPFAIL = {}   # ünvan -> səhv PIN cəhdlərinin vaxtları

def num(x, big=1e7):
    try: v = float(x)
    except (TypeError, ValueError): raise HTTPException(400, "rəqəm düzgün deyil")
    if not math.isfinite(v) or abs(v) > big: raise HTTPException(400, "rəqəm düzgün deyil")
    return v

def now(): return datetime.datetime.now(TZ)
def today(): return now().strftime("%Y-%m-%d")

@contextlib.contextmanager
def db():
    c = sqlite3.connect(DB, timeout=30); c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA foreign_keys=ON")
        with c: yield c
    finally: c.close()   # sqlite-in öz "with"i yalnız commit/rollback edir, bağlamır

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE, pin TEXT, salt TEXT, admin INT DEFAULT 0, active INT DEFAULT 1, fails INT DEFAULT 0, lock_until REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INT, created REAL);
CREATE TABLE IF NOT EXISTS cats(id INTEGER PRIMARY KEY, name TEXT, icon TEXT, ord INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, name TEXT, nick TEXT DEFAULT '', tel TEXT DEFAULT '', cat INT, token TEXT UNIQUE,
  lim REAL DEFAULT 0, note TEXT DEFAULT '', wa INT DEFAULT 1, created TEXT, uid INT, active INT DEFAULT 1, check_flag INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS entries(id INTEGER PRIMARY KEY, cuid TEXT UNIQUE, cid INT, amount REAL, d TEXT, ts TEXT, uid INT, note TEXT DEFAULT '',
  expr TEXT DEFAULT '', src TEXT DEFAULT 'app', void INT DEFAULT 0, void_uid INT, void_ts TEXT, void_why TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS cash(id INTEGER PRIMARY KEY, cuid TEXT UNIQUE, amount REAL, d TEXT, ts TEXT, uid INT, note TEXT DEFAULT '',
  void INT DEFAULT 0, void_uid INT, void_ts TEXT, void_why TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, uid INT, act TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS seen(uid INT, cid INT, kind TEXT, ts TEXT, PRIMARY KEY(uid,cid,kind));
"""
with db() as c:
    c.executescript(SCHEMA)
    cols = [r[1] for r in c.execute("PRAGMA table_info(users)")]
    if "role" not in cols:
        c.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'isci'")
        c.execute("UPDATE users SET role='admin' WHERE admin=1")
    if "ord" not in [r[1] for r in c.execute("PRAGMA table_info(users)")]:
        c.execute("ALTER TABLE users ADD COLUMN ord INT DEFAULT 99")
    if "sex" not in [r[1] for r in c.execute("PRAGMA table_info(customers)")]:
        c.execute("ALTER TABLE customers ADD COLUMN sex TEXT DEFAULT ''")
    if "check_note" not in [r[1] for r in c.execute("PRAGMA table_info(customers)")]:
        c.execute("ALTER TABLE customers ADD COLUMN check_note TEXT DEFAULT ''"); c.execute("ALTER TABLE customers ADD COLUMN check_uid INT")
    if "tel2" not in [r[1] for r in c.execute("PRAGMA table_info(customers)")]:
        c.execute("ALTER TABLE customers ADD COLUMN tel2 TEXT DEFAULT ''"); c.execute("ALTER TABLE customers ADD COLUMN wa2 INT DEFAULT 1")
    if not c.execute("SELECT 1 FROM cats").fetchone():
        c.executemany("INSERT INTO cats(name,icon,ord) VALUES(?,?,?)", [("Hərbiçilər", "🪖", 1), ("Kənd camaatı", "🏡", 2)])
    if not c.execute("SELECT 1 FROM settings WHERE k='tpl'").fetchone():
        c.execute("INSERT INTO settings VALUES('tpl',?)", ("Salam {ad}! Qardaşlar Meyvəlidə borcunuz {borc} ₼-dır. Hesabınıza baxmaq üçün: {link}",))

def h(pin, salt): return hashlib.pbkdf2_hmac("sha256", pin.encode(), salt.encode(), 120000).hex()
def audit(c, uid, act, detail): c.execute("INSERT INTO audit(ts,uid,act,detail) VALUES(?,?,?,?)", (now().isoformat(timespec="seconds"), uid, act, json.dumps(detail, ensure_ascii=False)))

def user_of(req: Request):
    tok = req.headers.get("x-token", "")
    with db() as c:
        r = c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.uid WHERE s.token=? AND u.active=1", (tok,)).fetchone()
    if not r: raise HTTPException(401, "giriş lazımdır")
    return dict(r)

def admin_of(req):
    u = user_of(req)
    if not u["admin"]: raise HTTPException(403, "yalnız sahibkar")
    return u

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
from fastapi.middleware.gzip import GZipMiddleware
app.add_middleware(GZipMiddleware, minimum_size=1000)

@app.middleware("http")
async def headers(req: Request, nxt):
    r = await nxt(req)
    r.headers["X-Content-Type-Options"] = "nosniff"; r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "no-referrer"; r.headers["Strict-Transport-Security"] = "max-age=31536000"
    return r

@app.get("/api/status")
def status(): return {"maint": os.path.exists(MAINT)}

# ---------- giriş ----------
@app.get("/api/users")
def users():
    with db() as c:
        return {"users": [dict(r) for r in c.execute("SELECT id,name,admin FROM users WHERE active=1 ORDER BY admin DESC,ord,id")],
                "setup": not c.execute("SELECT 1 FROM users").fetchone()}

@app.post("/api/setup")
async def setup(req: Request):
    b = await req.json(); name = (b.get("name") or "").strip(); pin = str(b.get("pin") or "")
    if not name or not pin.isdigit() or len(pin) != 4: raise HTTPException(400, "ad və 4 rəqəmli PIN")
    with lock, db() as c:
        if c.execute("SELECT 1 FROM users").fetchone(): raise HTTPException(400, "artıq quraşdırılıb")
        s = secrets.token_hex(8); c.execute("INSERT INTO users(name,pin,salt,admin,role) VALUES(?,?,?,1,'admin')", (name, h(pin, s), s))
    return {"ok": True}

@app.post("/api/login")
async def login(req: Request):
    b = await req.json()
    ip = req.client.host if req.client else "?"
    t = time.time(); bad = [x for x in IPFAIL.get(ip, []) if t - x < 900]
    if len(bad) >= 20: raise HTTPException(429, "çox səhv cəhd — 15 dəqiqə gözləyin")
    with lock, db() as c:
        u = c.execute("SELECT * FROM users WHERE id=? AND active=1", (b.get("uid"),)).fetchone()
        if not u: raise HTTPException(400, "istifadəçi yoxdur")
        if u["lock_until"] > time.time(): raise HTTPException(429, "çox səhv PIN — 5 dəqiqə gözləyin")
        if h(str(b.get("pin", "")), u["salt"]) != u["pin"]:
            f = u["fails"] + 1
            c.execute("UPDATE users SET fails=?, lock_until=? WHERE id=?", (0 if f >= 5 else f, time.time() + 300 if f >= 5 else 0, u["id"]))
            if len(IPFAIL) > 5000: IPFAIL.clear()
            IPFAIL[ip] = bad + [t]
            c.commit()   # aşağıdakı raise yazını geri qaytarmasın, yoxsa bloklama işləmir
            raise HTTPException(401, "PIN səhvdir")
        if b.get("old"): c.execute("DELETE FROM sessions WHERE token=?", (str(b["old"]),))
        tok = secrets.token_urlsafe(24)
        c.execute("UPDATE users SET fails=0 WHERE id=?", (u["id"],)); c.execute("INSERT INTO sessions VALUES(?,?,?)", (tok, u["id"], time.time()))
        audit(c, u["id"], "giriş", {})
    return {"token": tok, "user": {"id": u["id"], "name": u["name"], "admin": u["admin"], "role": u["role"]}}

@app.post("/api/logout")
def logout(req: Request):
    with db() as c: c.execute("DELETE FROM sessions WHERE token=?", (req.headers.get("x-token", ""),))
    return {"ok": True}

# ---------- məlumat ----------
@app.get("/api/data")
def data(req: Request):
    u = user_of(req)
    with db() as c:
        q = lambda s, a=(): [dict(r) for r in c.execute(s, a)]
        ents, cash_ = q("SELECT * FROM entries ORDER BY d,id"), q("SELECT * FROM cash ORDER BY d,id")
        custs = q("SELECT * FROM customers")
        if not u["admin"]:   # baş adminin hərəkətləri heç kimə görünmür
            adm = {r[0] for r in c.execute("SELECT id FROM users WHERE admin=1")}
            for row in ents + cash_ + custs:
                if row.get("uid") in adm: row["uid"] = None
                if row.get("void_uid") in adm: row["void_uid"] = None
                if row.get("check_uid") in adm: row["check_uid"] = None
        return {"me": {"id": u["id"], "name": u["name"], "admin": u["admin"], "role": u["role"]},
                "users": q("SELECT id,name,admin,active,role FROM users ORDER BY admin DESC,ord,id"), "cats": q("SELECT * FROM cats ORDER BY ord,id"),
                "customers": custs, "entries": ents, "cash": cash_,
                "tpl": c.execute("SELECT v FROM settings WHERE k='tpl'").fetchone()[0],
                "seen": q("SELECT cid,kind,ts FROM seen WHERE uid=?", (u["id"],)),
                "shop_tel": SHOP_TEL, "today": today(), "cards": json.loads(sget(c, "cards") or "[]"), "tg": tg_state(c) if u["admin"] else None}

@app.post("/api/seen")
async def seen(req: Request):
    u = user_of(req); b = await req.json()
    with db() as c:
        for k in b.get("kinds", []):
            c.execute("INSERT OR REPLACE INTO seen VALUES(?,?,?,?)", (u["id"], int(b["cid"]), k, now().isoformat(timespec="seconds")))
    return {"ok": True}

@app.post("/api/customer")
async def customer(req: Request):
    u = user_of(req); b = await req.json()
    f = {k: b.get(k) for k in ("name", "nick", "tel", "cat", "lim", "note", "wa", "sex", "tel2", "wa2") if k in b}
    for k in ("name", "nick", "tel", "note", "tel2"):
        if k in f: f[k] = str(f[k] or "").strip()[:500]
    if "lim" in f: f["lim"] = num(f["lim"] or 0)
    for k in ("cat", "wa", "wa2"):
        if k in f and f[k] is not None: f[k] = int(num(f[k]))
    if "sex" in f: f["sex"] = f["sex"] if f["sex"] in ("k", "q") else ""
    if b.get("first"): b["first"] = num(b["first"])
    with lock, db() as c:
        if b.get("id"):
            if not f: return {"ok": True}
            c.execute(f"UPDATE customers SET {','.join(k + '=?' for k in f)} WHERE id=?", (*f.values(), b["id"])); cid = b["id"]
            nm = (c.execute("SELECT name FROM customers WHERE id=?", (cid,)).fetchone() or ["?"])[0]
            audit(c, u["id"], f"{nm}: məlumat dəyişdi ({', '.join(f)})", {"id": cid, **f})
        else:
            if not f.get("name"): raise HTTPException(400, "ad lazımdır")
            f.setdefault("cat", c.execute("SELECT id FROM cats ORDER BY ord LIMIT 1").fetchone()[0])
            cur = c.execute(f"INSERT INTO customers({','.join(f)},token,created,uid) VALUES({','.join('?' * len(f))},?,?,?)",
                            (*f.values(), secrets.token_urlsafe(6), now().isoformat(timespec="seconds"), u["id"]))
            cid = cur.lastrowid; audit(c, u["id"], f"yeni müştəri: {f['name']}", {"id": cid, **f})
            if b.get("first"):
                # dəftərdən: siyahıda/borcda görünür, bugünkü/aylıq "verilən" hesabatına düşmür (hesabat() və monthDebt() src=="defter"-i xaric edir)
                c.execute("INSERT INTO entries(cuid,cid,amount,d,ts,uid,note,src) VALUES(?,?,?,?,?,?,?,?)",
                          (str(uuid.uuid4()), cid, float(b["first"]), today(), now().isoformat(timespec="seconds"), u["id"], "ilk nisyə", "defter"))
    return {"ok": True, "id": cid}

@app.post("/api/check")
def check(req: Request, b: dict = Body(...)):
    on = bool(b.get("on")); u = user_of(req); why = str(b.get("why") or "").strip()[:200]
    if on and not why: raise HTTPException(400, "səbəb yazılmalıdır")
    with lock, db() as c:
        r = c.execute("SELECT name,check_flag FROM customers WHERE id=?", (b.get("cid"),)).fetchone()
        if not r: raise HTTPException(404, "müştəri yoxdur")
        if on and r["check_flag"]: raise HTTPException(400, "artıq yoxlanmağa göndərilib")
        c.execute("UPDATE customers SET check_flag=?, check_note=?, check_uid=? WHERE id=?", (int(on), why if on else "", u["id"] if on else None, b["cid"]))
        audit(c, u["id"], f"{r['name']}: " + ("yoxlanmalı edildi" if on else "yoxlanıldı"), {"cid": b["cid"]})
    return {"ok": True}

@app.post("/api/customer/{cid}/newlink")
def newlink(cid: int, req: Request):
    u = user_of(req)
    with db() as c:
        c.execute("UPDATE customers SET token=? WHERE id=?", (secrets.token_urlsafe(6), cid)); audit(c, u["id"], "link yeniləndi", {"id": cid})
    return {"ok": True}

@app.post("/api/entry")
async def entry(req: Request):
    u = user_of(req); b = await req.json(); cu = b.get("cuid") or str(uuid.uuid4())
    src = str(b.get("src") or "app")[:20]; note = str(b.get("note") or "")[:500]
    b["amount"] = num(b.get("amount")); b["cid"] = int(num(b.get("cid"), 1e12)); b["expr"] = str(b.get("expr") or "")[:200]; cu = str(cu)[:64]
    if src == "duzelis" and not note.strip(): raise HTTPException(400, "düzəlişin səbəbi yazılmalıdır")
    with lock, db() as c:
        if c.execute("SELECT 1 FROM entries WHERE cuid=?", (cu,)).fetchone(): return {"ok": True, "dup": True}
        c.execute("INSERT INTO entries(cuid,cid,amount,d,ts,uid,note,expr,src) VALUES(?,?,?,?,?,?,?,?,?)",
                  (cu, b["cid"], float(b["amount"]), today(), now().isoformat(timespec="seconds"), u["id"],  # tarix yalnız serverin saatından: köhnə günə yazmaq olmaz
                   note, b.get("expr", ""), src))
        nm = (c.execute("SELECT name FROM customers WHERE id=?", (b["cid"],)).fetchone() or ["?"])[0]
        a = float(b["amount"])
        desc = f"düzəliş {'+' if a > 0 else ''}{a:g} ₼ (səbəb: {note})" if src == "duzelis" else (f"nisyə +{a:g} ₼" if a > 0 else f"ödəniş {abs(a):g} ₼")
        ts = str(b.get("ts") or "")
        if ts and ts[:10] != today(): desc += f" (telefonda yazılıb: {ts[8:10]}.{ts[5:7]} {ts[11:16]})"
        audit(c, u["id"], f"{nm}: {desc}", {"cid": b["cid"], "amount": a, "src": src})
    return {"ok": True}

@app.post("/api/markdefter")
async def markdefter(req: Request):
    u = admin_of(req); b = await req.json()
    with lock, db() as c:
        r = c.execute("SELECT * FROM entries WHERE id=? AND void=0", (b["id"],)).fetchone()
        if r is None: raise HTTPException(404, "yazı tapılmadı")
        if r["amount"] <= 0 or r["src"] in ("defter", "duzelis"):
            raise HTTPException(400, "bu yazı üçün tətbiq olunmur")
        c.execute("UPDATE entries SET src='defter', note=? WHERE id=?", (r["note"] or "ilk nisyə", r["id"]))
        nm = (c.execute("SELECT name FROM customers WHERE id=?", (r["cid"],)).fetchone() or ["?"])[0]
        audit(c, u["id"], f"{nm}: {r['amount']:g} ₼ ilkin borc (dəftər) kimi işarələndi",
              {"cid": r["cid"], "entry_id": r["id"], "amount": r["amount"]})
    return {"ok": True}

@app.post("/api/cash")
async def cash(req: Request):
    u = user_of(req); b = await req.json(); cu = str(b.get("cuid") or uuid.uuid4())[:64]
    b["amount"] = num(b.get("amount")); b["note"] = str(b.get("note") or "")[:500]
    with lock, db() as c:
        if c.execute("SELECT 1 FROM cash WHERE cuid=?", (cu,)).fetchone(): return {"ok": True, "dup": True}
        c.execute("INSERT INTO cash(cuid,amount,d,ts,uid,note) VALUES(?,?,?,?,?,?)",
                  (cu, float(b["amount"]), today(), now().isoformat(timespec="seconds"), u["id"], b.get("note", "")))
        ts = str(b.get("ts") or ""); late = f" (telefonda yazılıb: {ts[8:10]}.{ts[5:7]} {ts[11:16]})" if ts and ts[:10] != today() else ""
        audit(c, u["id"], f"kassa: {float(b['amount']):g} ₼{late}", {"amount": float(b["amount"])})
    return {"ok": True}

@app.post("/api/void")
async def void(req: Request):
    u = user_of(req); b = await req.json(); t = "entries" if b.get("kind") == "entry" else "cash"
    with lock, db() as c:
        c.execute(f"UPDATE {t} SET void=1, void_uid=?, void_ts=?, void_why=? WHERE id=? AND void=0",
                  (u["id"], now().isoformat(timespec="seconds"), b.get("why", ""), b["id"]))
        r = c.execute(f"SELECT * FROM {t} WHERE id=?", (b["id"],)).fetchone()
        desc = "kassa yazısı"
        if r is not None and t == "entries":
            nm = (c.execute("SELECT name FROM customers WHERE id=?", (r["cid"],)).fetchone() or ["?"])[0]
            desc = f"{nm}: {'nisyə' if r['amount'] > 0 else 'ödəniş'} {abs(r['amount']):g} ₼"
        audit(c, u["id"], f"LƏĞV etdi — {desc}" + (f" (səbəb: {b.get('why')})" if b.get("why") else ""), {"t": t, "id": b["id"]})
    return {"ok": True}

@app.post("/api/cat")
async def cat(req: Request):
    u = admin_of(req); b = await req.json()
    with db() as c:
        if b.get("id"): c.execute("UPDATE cats SET name=?, icon=? WHERE id=?", (b["name"], b.get("icon", "📁"), b["id"]))
        else: c.execute("INSERT INTO cats(name,icon,ord) VALUES(?,?,99)", (b["name"], b.get("icon", "📁")))
        audit(c, u["id"], "kateqoriya", b)
    return {"ok": True}

@app.post("/api/user")
async def user(req: Request):
    u = admin_of(req); b = await req.json()
    with lock, db() as c:
        if b.get("id"):
            if "active" in b: c.execute("UPDATE users SET active=? WHERE id=? AND admin=0", (int(b["active"]), b["id"]))
            if b.get("role") in ("isci", "nezaretci"): c.execute("UPDATE users SET role=? WHERE id=? AND admin=0", (b["role"], b["id"]))
            if b.get("pin"):
                if not re.fullmatch(r"[0-9]{4}", str(b["pin"])): raise HTTPException(400, "4 rəqəmli PIN")
                s = secrets.token_hex(8); c.execute("UPDATE users SET pin=?, salt=? WHERE id=?", (h(str(b["pin"]), s), s, b["id"]))
                c.execute("DELETE FROM sessions WHERE uid=?", (b["id"],))
        else:
            pin = str(b.get("pin", ""))
            if not b.get("name") or len(pin) != 4 or not pin.isdigit(): raise HTTPException(400, "ad və 4 rəqəmli PIN")
            s = secrets.token_hex(8); c.execute("INSERT INTO users(name,pin,salt) VALUES(?,?,?)", (b["name"].strip(), h(pin, s), s))
        audit(c, u["id"], "işçi", {k: v for k, v in b.items() if k != "pin"})
    return {"ok": True}

@app.post("/api/cards")
def cards(req: Request, b: dict = Body(...)):
    u = admin_of(req)
    L = [{k: str(x.get(k) or "").strip()[:n] for k, n in (("n", 30), ("t", 20), ("w", 20))} for x in (b.get("cards") or [])[:12]]
    if any(not x["n"] for x in L): raise HTTPException(400, "ad lazımdır")
    sset(cards=json.dumps(L, ensure_ascii=False))
    with lock, db() as c: audit(c, u["id"], "vizit kartlar dəyişdi", {"n": len(L)})
    return {"ok": True}

# ---------- telegram (nüsxə sahibkarın öz botuna gedir; token brauzerə qaytarılmır) ----------
def sget(c, k): r = c.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone(); return r[0] if r else ""
def sset(**kv):
    with lock, db() as c:
        for k, v in kv.items(): c.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, v))
def tg_state(c):
    chats = json.loads(sget(c, "tg_chats") or "[]")
    invites = json.loads(sget(c, "tg_invites") or "{}")
    bot = sget(c, "tg_bot")
    pending = [{"code": k, "name": v, "link": f"https://t.me/{bot}?start={k}"} for k, v in invites.items()]
    return {"bot": bot, "chats": chats, "pending": pending, "on": bool(chats), "last": sget(c, "tg_last")}
def tg_api(tok, m, data=None, ctype="application/json"):
    with urllib.request.urlopen(urllib.request.Request(f"https://api.telegram.org/bot{tok}/{m}", data=data, headers={"Content-Type": ctype}), timeout=60) as r:
        return json.load(r)["result"]

def tg_welcome(name):
    return (f"Hörmətli {name} bəy,\n\nQardaşlar Meyvəli proqramı haqqında qısa məlumat.\n\n"
            "Bu gündən etibarən, hər gecə saat 23:00-da bura avtomatik olaraq iki fayl gələcək:\n"
            "1) Adı .db ilə bitən fayl — proqramın bütün məlumatının texniki ehtiyat nüsxəsidir. Bunu açmağa ehtiyac yoxdur, toxunmadan saxlayın.\n"
            "2) PDF formatında, oxuna bilən gündəlik hesabat.\n\n"
            "Əlavə olaraq:\n- Ayın 15-də — ayın ilk yarısının (1–15) hesabatı\n- Ayın son günü — bütün ayın hesabatı\n"
            "da eyni qaydada PDF kimi gələcək.\n\nSizdən heç bir əməliyyat tələb olunmur, hər şey avtomatik işləyir.")

@app.post("/api/tg")
def tg_set(req: Request, b: dict = Body(...)):
    admin_of(req); do = b.get("do")
    with db() as c: tok, chats, invites = sget(c, "tg_token"), json.loads(sget(c, "tg_chats") or "[]"), json.loads(sget(c, "tg_invites") or "{}")
    if do == "off": sset(tg_token="", tg_bot="", tg_chats="[]", tg_invites="{}", tg_offset="", tg_last=""); return {"ok": True}
    if do == "unlink":
        chats = [x for x in chats if x["id"] != str(b.get("id"))]; sset(tg_chats=json.dumps(chats, ensure_ascii=False)); return {"ok": True}
    if do == "uninvite":
        invites.pop(str(b.get("code", "")), None); sset(tg_invites=json.dumps(invites, ensure_ascii=False)); return {"ok": True}
    if do == "token":
        tok = str(b.get("token", "")).strip()
        if not re.fullmatch(r"\d{5,}:[\w-]{30,}", tok): raise HTTPException(400, "Token düzgün deyil")
        try: bot = tg_api(tok, "getMe")["username"]
        except Exception: raise HTTPException(400, "Telegram bu tokeni tanımadı")
        sset(tg_token=tok, tg_bot=bot, tg_chats="[]", tg_invites="{}", tg_offset="", tg_last=""); return {"ok": True}
    if not tok: raise HTTPException(400, "Əvvəlcə tokeni yazın")
    if do == "invite":
        name = str(b.get("name", "")).strip()
        if not name: raise HTTPException(400, "Ad yazın")
        with db() as c2: bot = sget(c2, "tg_bot")
        code = secrets.token_hex(6); invites[code] = name
        sset(tg_invites=json.dumps(invites, ensure_ascii=False))
        return {"ok": True, "link": f"https://t.me/{bot}?start={code}", "name": name}
    if not chats: raise HTTPException(400, "Qoşulan yoxdur")
    if not tg(backup(True)): raise HTTPException(502, "Nüsxə göndərilmədi, bir də yoxlayın")
    return {"ok": True}

def tg_poll_loop():
    """Hər bir neçə saniyədə yoxlayır: kimsə dəvət linkindən Start bassa, botun özü ona fərdi xoş gəldin mesajı göndərir və onu siyahıya əlavə edir."""
    while True:
        try:
            with db() as c: tok, offset, chats, invites = sget(c, "tg_token"), sget(c, "tg_offset"), json.loads(sget(c, "tg_chats") or "[]"), json.loads(sget(c, "tg_invites") or "{}")
            if tok and invites:
                body = json.dumps({"offset": int(offset) if offset else 0, "timeout": 0}).encode()
                ups = tg_api(tok, "getUpdates", body, "application/json")
                known = {x["id"] for x in chats}; maxid = int(offset) - 1 if offset else -1; changed = False
                for x in ups:
                    maxid = max(maxid, x["update_id"])
                    m = x.get("message") or {}
                    if (m.get("chat") or {}).get("type") != "private": continue
                    t = (m.get("text") or "").strip()
                    if not t.startswith("/start "): continue
                    code = t.split(" ", 1)[1].strip()
                    if code not in invites: continue
                    name = invites.pop(code); changed = True; cid = str(m["chat"]["id"])
                    if cid not in known:
                        chats.append({"id": cid, "name": name}); known.add(cid)
                        try:
                            body2 = json.dumps({"chat_id": cid, "text": tg_welcome(name)}).encode()
                            tg_api(tok, "sendMessage", body2, "application/json")
                        except Exception as e: print("xoş gəldin mesajı xətası:", cid, e)
                if changed or maxid >= (int(offset) if offset else 0):
                    sset(tg_chats=json.dumps(chats, ensure_ascii=False), tg_invites=json.dumps(invites, ensure_ascii=False), tg_offset=str(maxid + 1))
        except Exception as e: print("tg poll xətası:", e)
        time.sleep(12)

@app.post("/api/tpl")
async def tpl(req: Request):
    admin_of(req); b = await req.json()
    with db() as c: c.execute("INSERT OR REPLACE INTO settings VALUES('tpl',?)", (b["tpl"],))
    return {"ok": True}

@app.get("/api/audit")
def get_audit(req: Request):
    u = user_of(req)
    if u["admin"]: where = ""
    elif u["role"] == "nezaretci": where = "WHERE uid NOT IN (SELECT id FROM users WHERE admin=1)"
    else: raise HTTPException(403, "icazə yoxdur")
    with db() as c:
        return [dict(r) for r in c.execute(f"SELECT a.id,a.ts,a.uid,a.act,u.name FROM audit a LEFT JOIN users u ON u.id=a.uid {where.replace('uid','a.uid',1)} ORDER BY a.id DESC LIMIT 500")]

@app.get("/api/export")
def export(req: Request):
    admin_of(req); f = backup(force=True)
    return FileResponse(f, filename=os.path.basename(f), media_type="application/octet-stream")

# ---------- hesabat faylı (A4 PDF / Word) ----------
FONTS = [os.environ.get("QM_FONT", ""), r"C:\Windows\Fonts\arial.ttf", "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]
FONTS_B = [os.environ.get("QM_FONT_B", ""), r"C:\Windows\Fonts\arialbd.ttf", "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"]
def _font(lst): return next((f for f in lst if f and os.path.exists(f)), None)
def fmz(n): return f"{n:,.2f}".replace(",", " ").replace(".", ",")

def report_data(u, kind, v):
    with db() as c:
        cats = {r["id"]: r["name"] for r in c.execute("SELECT id,name FROM cats")}
        cus = {r["id"]: dict(r) for r in c.execute("SELECT * FROM customers")}
        adm = {r[0] for r in c.execute("SELECT id FROM users WHERE admin=1")}
        names = {r[0]: r[1] for r in c.execute("SELECT id,name FROM users")}
        if kind == "yarim":
            d0, d1 = v + "-01", v + "-15"
            E = [dict(r) for r in c.execute("SELECT * FROM entries WHERE void=0 AND src NOT IN ('defter','duzelis') AND d BETWEEN ? AND ? ORDER BY d,id", (d0, d1))]
            C = [dict(r) for r in c.execute("SELECT * FROM cash WHERE void=0 AND d BETWEEN ? AND ? ORDER BY d,id", (d0, d1))]
        else:
            ln = {"gun": 10, "ay": 7, "il": 4}[kind]
            E = [dict(r) for r in c.execute("SELECT * FROM entries WHERE void=0 AND src NOT IN ('defter','duzelis') AND substr(d,1,?)=? ORDER BY d,id", (ln, v))]
            C = [dict(r) for r in c.execute("SELECT * FROM cash WHERE void=0 AND substr(d,1,?)=? ORDER BY d,id", (ln, v))]
        bal = {r[0]: r[1] for r in c.execute("SELECT cid,SUM(amount) FROM entries WHERE void=0 GROUP BY cid")}
    who = lambda uid: "" if (uid in adm and not u["admin"]) else names.get(uid, "")
    title = {"gun": "Gündəlik hesabat", "ay": "Aylıq hesabat", "il": "İllik hesabat", "yarim": "Yarım aylıq hesabat"}[kind]
    per = {"gun": f"{v[8:10]}.{v[5:7]}.{v[:4]}", "ay": f"{v[5:7]}.{v[:4]}", "il": v, "yarim": f"01–15.{v[5:7]}.{v[:4]}"}[kind]
    giv = [e for e in E if e["amount"] > 0]; qay = [e for e in E if e["amount"] < 0]
    def bycat(lst):
        out = {}
        for e in lst: k = cats.get(cus.get(e["cid"], {}).get("cat"), "?"); out[k] = out.get(k, 0) + abs(e["amount"])
        return out
    row = lambda e: [e["d"][8:10] + "." + e["d"][5:7] + ("" if kind != "gun" else " " + (e["ts"] or "")[11:16]), cus.get(e["cid"], {}).get("name", "?"),
                     cats.get(cus.get(e["cid"], {}).get("cat"), ""), fmz(abs(e["amount"])), who(e["uid"])]
    debt = sorted([(cats.get(x["cat"], ""), x["name"], x["tel"] or x["tel2"] or "", bal.get(x["id"], 0)) for x in cus.values() if x["active"] and bal.get(x["id"], 0) > 0.004],
                  key=lambda t: (t[0], -t[3]))
    xerc = [x for x in C if x["amount"] < 0]
    xrows = [[x["d"][8:10] + "." + x["d"][5:7] + ("" if kind != "gun" else " " + (x["ts"] or "")[11:16]), x["note"] or "", fmz(abs(x["amount"])), who(x["uid"])] for x in xerc]
    return dict(title=title, per=per, nag=sum(x["amount"] for x in C), giv=giv, qay=qay, gsum=sum(e["amount"] for e in giv),
                qsum=-sum(e["amount"] for e in qay), gcat=bycat(giv), qcat=bycat(qay), grows=[row(e) for e in giv], qrows=[row(e) for e in qay], debt=debt,
                xsum=-sum(x["amount"] for x in xerc), xrows=xrows,
                printed=now().strftime("%d.%m.%Y %H:%M"), by=u["name"])

def make_pdf(R):
    from fpdf import FPDF
    pdf = FPDF(format="A4"); pdf.set_auto_page_break(True, 15); pdf.add_page()
    pdf.add_font("F", "", _font(FONTS)); pdf.add_font("F", "B", _font(FONTS_B) or _font(FONTS))
    G = (30, 58, 95)
    pdf.set_font("F", "B", 17); pdf.set_text_color(*G); pdf.cell(0, 9, SHOP, new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("F", "", 12); pdf.set_text_color(30, 30, 30); pdf.cell(0, 7, f"{R['title']}: {R['per']}", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("F", "", 9); pdf.set_text_color(110, 110, 110); pdf.cell(0, 5, f"Çap: {R['printed']} · {R['by']}", new_x="LMARGIN", new_y="NEXT"); pdf.ln(3)
    pdf.set_text_color(30, 30, 30)
    def kv(k, v, col=(30, 30, 30)):
        pdf.set_font("F", "", 11); pdf.cell(70, 7, k); pdf.set_font("F", "B", 11); pdf.set_text_color(*col); pdf.cell(0, 7, v + " ₼", new_x="LMARGIN", new_y="NEXT"); pdf.set_text_color(30, 30, 30)
    kv("Nağd (xərc çıxılandan sonra)", fmz(R["nag"])); kv("Nisyəyə verilən", fmz(R["gsum"]), (179, 38, 30)); kv("Qaytarılan nisyə", fmz(R["qsum"]), (29, 122, 53))
    kv("Xərc / kənara verilən nağd", fmz(R["xsum"]), (179, 38, 30))
    for k, v in R["qcat"].items(): pdf.set_font("F", "", 9); pdf.cell(0, 5, f"     qaytaran — {k}: {fmz(v)} ₼", new_x="LMARGIN", new_y="NEXT")
    def table(head, rows, widths, title):
        pdf.ln(3); pdf.set_font("F", "B", 12); pdf.set_text_color(*G); pdf.cell(0, 8, title, new_x="LMARGIN", new_y="NEXT"); pdf.set_text_color(30, 30, 30)
        if not rows: pdf.set_font("F", "", 10); pdf.cell(0, 6, "Yazı yoxdur", new_x="LMARGIN", new_y="NEXT"); return
        with pdf.table(col_widths=widths, text_align=["LEFT"] * (len(widths) - 2) + ["RIGHT", "LEFT"],
                       line_height=6, headings_style=__import__("fpdf").fonts.FontFace(emphasis="BOLD", fill_color=(227, 234, 242))) as t:
            pdf.set_font("F", "", 9)
            for r in [head] + rows: t.row([str(x) for x in r])
    table(["Tarix", "Müştəri", "Kateqoriya", "₼", "Yazan"], R["grows"], (18, 62, 34, 22, 30), "Nisyəyə verilənlər")
    table(["Tarix", "Müştəri", "Kateqoriya", "₼", "Yazan"], R["qrows"], (18, 62, 34, 22, 30), "Qaytarılan nisyə")
    table(["Tarix", "Səbəb", "₼", "Yazan"], R["xrows"], (20, 76, 30, 40), "Xərc / kənara verilən nağd")
    tot = sum(d[3] for d in R["debt"])
    pdf.ln(3); pdf.set_font("F", "B", 12); pdf.set_text_color(*G); pdf.cell(0, 8, f"Hazırkı borclar — {len(R['debt'])} nəfər, {fmz(tot)} ₼", new_x="LMARGIN", new_y="NEXT"); pdf.set_text_color(30, 30, 30)
    with pdf.table(col_widths=(34, 70, 40, 26), text_align=("LEFT", "LEFT", "LEFT", "RIGHT"), line_height=5.5,
                   headings_style=__import__("fpdf").fonts.FontFace(emphasis="BOLD", fill_color=(227, 234, 242))) as t:
        pdf.set_font("F", "", 9); t.row(["Kateqoriya", "Müştəri", "Telefon", "Borc ₼"])
        for d in R["debt"]: t.row([d[0], d[1], d[2], fmz(d[3])])
    return bytes(pdf.output())

def make_docx(R):
    import io, docx
    from docx.shared import Pt, Mm
    d = docx.Document(); sec = d.sections[0]; sec.page_width, sec.page_height = Mm(210), Mm(297)
    for m in ("left_margin", "right_margin"): setattr(sec, m, Mm(15))
    st = d.styles["Normal"]; st.font.name = "Arial"; st.font.size = Pt(10)
    d.add_heading(SHOP, 1); d.add_paragraph(f"{R['title']}: {R['per']}  ·  çap: {R['printed']} · {R['by']}")
    p = d.add_paragraph(); p.add_run(f"Nağd (xərc çıxılandan sonra): {fmz(R['nag'])} ₼\nNisyəyə verilən: {fmz(R['gsum'])} ₼\nQaytarılan nisyə: {fmz(R['qsum'])} ₼\nXərc / kənara verilən nağd: {fmz(R['xsum'])} ₼").bold = True
    def tab(head, rows, title):
        d.add_heading(title, 2)
        if not rows: d.add_paragraph("Yazı yoxdur"); return
        t = d.add_table(rows=1, cols=len(head)); t.style = "Light Grid Accent 3"
        for i, h in enumerate(head): t.rows[0].cells[i].text = h
        for r in rows:
            cs = t.add_row().cells
            for i, x in enumerate(r): cs[i].text = str(x)
    tab(["Tarix", "Müştəri", "Kateqoriya", "₼", "Yazan"], R["grows"], "Nisyəyə verilənlər")
    tab(["Tarix", "Müştəri", "Kateqoriya", "₼", "Yazan"], R["qrows"], "Qaytarılan nisyə")
    tab(["Tarix", "Səbəb", "₼", "Yazan"], R["xrows"], "Xərc / kənara verilən nağd")
    tot = sum(x[3] for x in R["debt"])
    tab(["Kateqoriya", "Müştəri", "Telefon", "Borc ₼"], [[a, b, c_, fmz(v)] for a, b, c_, v in R["debt"]], f"Hazırkı borclar — {len(R['debt'])} nəfər, {fmz(tot)} ₼")
    bio = io.BytesIO(); d.save(bio); return bio.getvalue()

@app.get("/api/report")
def report(req: Request, kind: str = "gun", v: str = "", fmt: str = "pdf"):
    u = user_of(req)
    if kind not in ("gun", "ay", "il"): raise HTTPException(400, "kind")
    v = v or today()[: {"gun": 10, "ay": 7, "il": 4}[kind]]
    if not re.fullmatch(r"[0-9]{4}(-[0-9]{2}){0,2}", v): raise HTTPException(400, "tarix")
    R = report_data(u, kind, v)
    from fastapi.responses import Response
    base = f"Qardaslar_{ {'gun':'gunluk','ay':'ayliq','il':'illik'}[kind] }_{v}"
    if fmt == "docx":
        return Response(make_docx(R), media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        headers={"Content-Disposition": f'attachment; filename="{base}.docx"'})
    return Response(make_pdf(R), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{base}.pdf"'})

# ---------- səs ----------
MODEL = None
def model():
    global MODEL
    if MODEL is None:
        import glob, site
        for sp in site.getsitepackages() + [site.getusersitepackages()]:
            for d in glob.glob(os.path.join(sp, "nvidia", "*", "bin")):
                try: os.add_dll_directory(d)
                except Exception: pass
                os.environ["PATH"] = d + os.pathsep + os.environ.get("PATH", "")
        from faster_whisper import WhisperModel
        name = os.environ.get("QM_WHISPER", "large-v3-turbo")
        try: MODEL = WhisperModel(name, device="cuda", compute_type="float16")
        except Exception: MODEL = WhisperModel(name, device="cpu", compute_type="int8")
    return MODEL

GEMINI_MODEL = os.environ.get("QM_GEMINI_MODEL", "gemini-flash-lite-latest")
def stt_gemini(wav):
    import base64
    key = os.environ.get("GEMINI_API_KEY", "")
    body = {"contents": [{"parts": [{"text": "Bu qısa səs yazısını Azərbaycan dilində olduğu kimi mətnə çevir. Yalnız mətni yaz, izahat vermə. Rəqəmləri rəqəmlə yaz. Pul vahidini (manat və ya qəpik) eşitdiyin kimi saxla, çevirmə: 70 qəpik deyilibsə 70 qəpik yaz."},
                                    {"inline_data": {"mime_type": "audio/wav", "data": base64.b64encode(wav).decode()}}]}]}
    rq = urllib.request.Request(f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent",
                                data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "x-goog-api-key": key})
    with urllib.request.urlopen(rq, timeout=40) as resp:
        r = json.load(resp)
    return r["candidates"][0]["content"]["parts"][0]["text"].strip()

def stt_local(pcm, names):
    segs, _ = model().transcribe(pcm, language="az", beam_size=5, vad_filter=True,
        initial_prompt="Nisyə, manat, ödədi, borcunu qaytardı, iyirmi beş manat. " + names)
    return " ".join(s.text.strip() for s in segs).strip()

@app.post("/api/voice")
async def voice(req: Request, audio: UploadFile = File(...)):
    user_of(req); raw = await audio.read(8_000_001)
    if len(raw) > 8_000_000: raise HTTPException(413, "səs yazısı çox uzundur")
    try:
        import imageio_ffmpeg; ff = imageio_ffmpeg.get_ffmpeg_exe()
    except Exception: ff = "ffmpeg"
    src = os.path.join(tempfile.gettempdir(), "qm_" + secrets.token_hex(4) + ".webm")
    with open(src, "wb") as f: f.write(raw)
    try:
        wav = subprocess.run([ff, "-loglevel", "error", "-protocol_whitelist", "file,pipe", "-t", "120", "-i", src, "-ac", "1", "-ar", "16000", "-f", "wav", "-"], capture_output=True, check=True, timeout=60).stdout
    finally: os.remove(src)
    if os.environ.get("GEMINI_API_KEY") and os.environ.get("QM_STT", "gemini") == "gemini":
        try: return {"text": stt_gemini(wav), "via": "gemini"}
        except Exception as e: print("gemini stt failed:", repr(e)[:200])
    with db() as c: names = ", ".join(r[0] for r in c.execute("SELECT name FROM customers WHERE active=1 LIMIT 120"))
    import numpy as np
    pcm = np.frombuffer(wav[wav.find(b"data") + 8:], "<i2").astype("float32") / 32768
    return {"text": stt_local(pcm, names), "via": "local"}

# ---------- müştərinin öz səhifəsi ----------
@app.get("/b/{token}", response_class=HTMLResponse)
def borc(token: str):
    with db() as c:
        cu = c.execute("SELECT * FROM customers WHERE token=? AND active=1", (token,)).fetchone()
        if not cu: return HTMLResponse("<h3 style='font-family:sans-serif'>Link köhnədir. Mağazadan yenisini istəyin.</h3>", 404)
        es = c.execute("SELECT amount,d,note,src FROM entries WHERE cid=? AND void=0 ORDER BY d DESC,id DESC", (cu["id"],)).fetchall()
    e_ = html.escape; tot = sum(e["amount"] for e in es)
    paid = -sum(e["amount"] for e in es if e["amount"] < 0); lim_d = (now() - datetime.timedelta(days=30)).strftime("%Y-%m-%d"); mon_tot = 0   # proqramdakı monthDebt ilə eyni: ödəniş köhnə borcdan silinir, dəftər borcu sayılmır
    for e in reversed(es):
        if e["amount"] > 0:
            t = min(e["amount"], max(paid, 0)); paid -= t
            if e["src"] not in ("defter", "duzelis") and e["d"] >= lim_d: mon_tot += e["amount"] - t
    lbl = lambda e: "Düzəliş" if e["src"] == "duzelis" else ("Nisyə" if e["amount"] > 0 else "Ödəniş")
    rows = "".join(f"<div class=r><span>{datetime.date.fromisoformat(e['d']).strftime('%d.%m.%Y')}<i>{lbl(e)}"
                   f"{(' · ' + e_(e['note'])) if e['note'] and e['note']!='ilk nisyə' and e['src']!='defter' else ''}</i></span><b class={'p' if e['amount']>0 else 'm'}>"
                   f"{'+' if e['amount']>0 else '−'}{fmz(abs(e['amount']))} ₼</b></div>" for e in es[:5]) or "<p class=n>Qeyd yoxdur.</p>"
    fname = cu["name"].split(" ")[0]
    sx = cu["sex"] if "sex" in cu.keys() else ""
    hon = " bəy" if sx == "k" else " xanım" if sx == "q" else " xanım" if re.search(r"xanım|bibi", (cu["name"] + " " + (cu["nick"] or "")), re.I) else ""
    return f"""<!doctype html><html lang=az><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<meta name=robots content=noindex><meta name=theme-color content="#1E3A5F"><title>{SHOP} · borc kartı</title>
<link href="https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,600&family=Manrope:wght@500;600;700;800&display=swap" rel=stylesheet>
<style>
:root{{--navy:#1E3A5F;--navy2:#2C5282;--ivory:#EFE8D8;--bg:#F7F5F0;--gold:#D6B05C;--ink:#1b2430;--mut:#6b6f66;--line:#e9e6dd;--p:#b3261e;--m:#1d7a35}}
*{{box-sizing:border-box;-webkit-user-select:none;user-select:none;-webkit-touch-callout:none;-webkit-tap-highlight-color:transparent}}body{{margin:0;background:var(--bg);color:var(--ink);font-family:Manrope,system-ui,sans-serif}}
.wrap{{max-width:480px;margin:0 auto;min-height:100vh;display:flex;flex-direction:column}}
.top{{color:var(--ivory);padding:16px 20px 20px;border-radius:0 0 22px 22px;text-shadow:0 1px 6px #00000066;
  background:linear-gradient(100deg,#1E3A5F 0%,#1E3A5Ff5 42%,#2C528299 66%,#2C528240 100%),url(/img/bg_bugun_blur.jpg) right center/cover no-repeat}}
.brand{{display:flex;align-items:center;gap:12px}}.brand img{{width:40px;height:40px;border-radius:11px}}
.brand b{{font-family:Fraunces,Georgia,serif;font-weight:600;font-size:17px;letter-spacing:.2px}}
.who{{font-size:19px;font-weight:700;letter-spacing:-.2px;margin:14px 0 8px}}
.lab{{font-size:12.5px;opacity:.8}}
.big{{font-family:Fraunces,Georgia,serif;font-weight:600;font-size:36px;line-height:1.1;margin:0 0 4px;font-variant-numeric:tabular-nums}}
.sub{{font-size:12.5px;opacity:.88}}.sub i{{font-style:normal;color:var(--gold);font-weight:700}}
.gl{{width:40px;height:3px;border-radius:2px;background:var(--gold);margin:12px 0 0}}
main{{padding:18px 20px 4px;flex:1}}
h2{{font-size:13px;margin:0 0 6px;color:var(--navy);letter-spacing:.2px}}
.r{{display:flex;justify-content:space-between;align-items:baseline;gap:12px;padding:12px 0;border-bottom:1px solid var(--line);font-size:15px}}.r:last-child{{border:0}}
.r span{{display:flex;flex-direction:column;font-weight:600;font-variant-numeric:tabular-nums}}.r i{{font-style:normal;font-weight:500;font-size:12.5px;color:var(--mut);margin-top:2px}}
.r b{{font-variant-numeric:tabular-nums;white-space:nowrap}}.p{{color:var(--p)}}.m{{color:var(--m)}}.n{{font-size:13px;color:var(--mut)}}
.foot{{margin:14px 14px 12px;border-radius:22px;padding:18px 20px;text-align:center;color:var(--ivory);text-shadow:0 1px 6px #00000066;
  background:linear-gradient(160deg,#1E3A5Fd9 0%,#1E3A5Fb3 50%,#2C528273 100%),url(/img/card_back.jpg) center/cover no-repeat}}
.foot img{{width:44px;height:44px;border-radius:12px;box-shadow:0 6px 16px #0006}}
.foot .t{{font-family:Fraunces,Georgia,serif;font-weight:600;font-size:18px;margin:10px 0 0}}
.foot .gl{{margin:12px auto}}
.foot p{{margin:0;font-size:13.5px;line-height:1.55;opacity:.92}}
.priv{{text-align:center;font-size:12px;color:var(--mut);padding:0 20px 22px}}
</style></head><body><div class=wrap>
<section class=top><div class=brand><img src="/img/icon-192.png" alt=""><b>{SHOP}</b></div>
<div class=who>Salam, {e_(fname)}{hon}</div><div class=lab>Hazırkı borc</div><div class=big>{fmz(tot)} ₼</div>
<div class=sub>{f"Bu ayın borcu: <i>{fmz(mon_tot)} ₼</i> · " if mon_tot > 0.004 else ""}{now().strftime('%d.%m.%Y')} · {now().strftime('%H:%M')}</div><div class=gl></div></section>
<main><h2>Son yazılan nisyə</h2>{rows}</main>
<section class=foot><img src="/img/icon-192.png" alt=""><div class=t>{SHOP}</div><div class=gl></div>
<p>Borcun ödənilməsi üçün münasib vaxtda müraciət etməyiniz xahiş olunur. Təşəkkür edirik.</p></section>
<div class=priv>🔒 Bu səhifə yalnız sizə məxsusdur.</div></div></body></html>"""

# ---------- nüsxə ----------
def backup(force=False):
    f = os.path.join(DATA, "backups", "qm_" + now().strftime("%Y%m%d") + ".db")
    if force or not os.path.exists(f):
        with db() as c:
            dst = sqlite3.connect(f + ".tmp"); c.backup(dst); dst.close(); os.replace(f + ".tmp", f)
        old = sorted(x for x in os.listdir(os.path.join(DATA, "backups")) if x.startswith("qm_") and x.endswith(".db"))
        for x in old[:-90]:
            if x[9:11] != "01": os.remove(os.path.join(DATA, "backups", x))   # ayın 1-i həmişəlik saxlanır
    return f

def tg_send_doc(data, filename, caption, ctype="application/octet-stream"):
    """Bütün qoşulmuş Telegram alıcılarına bir sənəd göndərir. Heç olmasa biri alsa True qaytarır."""
    with db() as c: tok, chats = sget(c, "tg_token"), json.loads(sget(c, "tg_chats") or "[]")
    if not tok or not chats: return False
    ok_any = False
    for ch in chats:
        try:
            b = uuid.uuid4().hex
            body = (f"--{b}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{ch['id']}\r\n--{b}\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n"
                    f"{caption}\r\n--{b}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{filename}\"\r\n"
                    f"Content-Type: {ctype}\r\n\r\n").encode() + data + f"\r\n--{b}--\r\n".encode()
            tg_api(tok, "sendDocument", body, f"multipart/form-data; boundary={b}"); ok_any = True
        except Exception as e: print("tg göndərmə xətası:", ch.get("id"), type(e).__name__, getattr(e, "code", ""))
    return ok_any

def tg(path):
    cp = path + ".tg"
    try:
        a = sqlite3.connect(path); d = sqlite3.connect(cp); a.backup(d); a.close()
        d.execute("DELETE FROM sessions"); d.execute("DELETE FROM settings WHERE k LIKE 'tg\\_%' ESCAPE '\\'"); d.commit(); d.execute("VACUUM"); d.close()   # giriş açarları göndərilmir
        with open(cp, "rb") as f: cp_data = f.read()
        ok = tg_send_doc(cp_data, os.path.basename(path), f"🍎 {SHOP} — nüsxə {now().strftime('%d.%m.%Y %H:%M')}")
        if ok: sset(tg_last=now().strftime("%d.%m.%Y %H:%M"))
        return ok
    except Exception as e: print("tg nüsxə xətası:", type(e).__name__, getattr(e, "code", "")); return False
    finally:
        if os.path.exists(cp): os.remove(cp)

def report_pdf(kind, v):
    R = report_data({"admin": 1, "name": "Avtomatik"}, kind, v)
    base = {"gun": "gunluk", "ay": "ayliq", "il": "illik", "yarim": "yarim_ayliq"}[kind]
    return make_pdf(R), f"Qardaslar_{base}_{v}.pdf", R["title"], R["per"]

def report_send():
    """Hər gecə saat 00:0x-da bir əvvəlki günün hesabatını, ayın son günündən sonrakı gecə isə aylıq hesabatı da Telegram-dakı hamıya PDF kimi göndərir."""
    y = now() - datetime.timedelta(days=1)
    d = y.strftime("%Y-%m-%d")
    with db() as c: rep_day, rep_month = sget(c, "rep_day"), sget(c, "rep_month")
    if rep_day != d:
        try:
            data, fname, title, per = report_pdf("gun", d)
            if tg_send_doc(data, fname, f"📄 {title} — {per}", "application/pdf"): sset(rep_day=d)
        except Exception as e: print("günlük hesabat xətası:", e)
    ym = y.strftime("%Y-%m")
    last_day = calendar.monthrange(y.year, y.month)[1]
    if y.day == last_day and rep_month != ym:
        try:
            data, fname, title, per = report_pdf("ay", ym)
            if tg_send_doc(data, fname, f"📄 {title} — {per}", "application/pdf"): sset(rep_month=ym)
        except Exception as e: print("aylıq hesabat xətası:", e)
    with db() as c: rep_half = sget(c, "rep_half")
    if y.day == 15 and rep_half != ym:
        try:
            data, fname, title, per = report_pdf("yarim", ym)
            if tg_send_doc(data, fname, f"📄 {title} — {per}", "application/pdf"): sset(rep_half=ym)
        except Exception as e: print("yarım aylıq hesabat xətası:", e)

def backup_loop():
    while True:
        try:
            if now().hour == 0:
                with db() as c: last = sget(c, "tg_last")
                f = os.path.join(DATA, "backups", "qm_" + now().strftime("%Y%m%d") + ".db")
                f = backup(os.path.exists(f) and datetime.datetime.fromtimestamp(os.path.getmtime(f), TZ).hour != 0)   # gündüz alınan nüsxə gecəyarı təzələnir
                if not (last[:10] == now().strftime("%d.%m.%Y") and last[11:13] == "00"): tg(f)   # alınmasa 10 dəqiqədən bir təkrar
                report_send()
        except Exception as e: print("nüsxə xətası:", e)
        time.sleep(600)

app.mount("/", StaticFiles(directory=os.path.join(HERE, "app"), html=True), name="app")

if __name__ == "__main__":
    threading.Thread(target=backup_loop, daemon=True).start()
    threading.Thread(target=tg_poll_loop, daemon=True).start()
    if os.environ.get("QM_PRELOAD", "1") == "1": threading.Thread(target=model, daemon=True).start()
    uvicorn.run(app, host=os.environ.get("QM_HOST", "0.0.0.0"), port=PORT, log_level="warning")
