"""Qardaşlar Meyvəli — nisyə, kassa, hesabat serveri.
Məlumat: data/qm.db (SQLite). Heç nə silinmir: səhv yazı "ləğv" olunur, kim/nə vaxt saxlanır.
Hər gün avtomatik nüsxə: data/backups/qm_YYYYMMDD.db (+ QM_TG_TOKEN/QM_TG_CHAT varsa Telegram-a).
İşə sal:  python server.py   →  http://localhost:8790"""
import os, sys, json, time, sqlite3, secrets, hashlib, threading, tempfile, subprocess, html, datetime, urllib.request, uuid
if sys.stdout: sys.stdout.reconfigure(encoding="utf-8")
from fastapi import FastAPI, Request, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
import uvicorn

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("QM_DATA", os.path.join(HERE, "data")); os.makedirs(os.path.join(DATA, "backups"), exist_ok=True)
DB = os.path.join(DATA, "qm.db"); PORT = int(os.environ.get("QM_PORT", "8790"))
SHOP = "Qardaşlar Meyvəli"; SHOP_TEL = os.environ.get("QM_SHOP_TEL", "")
TZ = datetime.timezone(datetime.timedelta(hours=4))  # Bakı
lock = threading.Lock()

def now(): return datetime.datetime.now(TZ)
def today(): return now().strftime("%Y-%m-%d")

def db():
    c = sqlite3.connect(DB, timeout=30); c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA foreign_keys=ON"); return c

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
"""
with db() as c:
    c.executescript(SCHEMA)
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

# ---------- giriş ----------
@app.get("/api/users")
def users():
    with db() as c:
        return {"users": [dict(r) for r in c.execute("SELECT id,name,admin FROM users WHERE active=1 ORDER BY admin DESC,name")],
                "setup": not c.execute("SELECT 1 FROM users").fetchone()}

@app.post("/api/setup")
async def setup(req: Request):
    b = await req.json(); name = (b.get("name") or "").strip(); pin = str(b.get("pin") or "")
    if not name or not pin.isdigit() or len(pin) != 4: raise HTTPException(400, "ad və 4 rəqəmli PIN")
    with lock, db() as c:
        if c.execute("SELECT 1 FROM users").fetchone(): raise HTTPException(400, "artıq quraşdırılıb")
        s = secrets.token_hex(8); c.execute("INSERT INTO users(name,pin,salt,admin) VALUES(?,?,?,1)", (name, h(pin, s), s))
    return {"ok": True}

@app.post("/api/login")
async def login(req: Request):
    b = await req.json()
    with lock, db() as c:
        u = c.execute("SELECT * FROM users WHERE id=? AND active=1", (b.get("uid"),)).fetchone()
        if not u: raise HTTPException(400, "istifadəçi yoxdur")
        if u["lock_until"] > time.time(): raise HTTPException(429, "çox səhv PIN — 5 dəqiqə gözləyin")
        if h(str(b.get("pin", "")), u["salt"]) != u["pin"]:
            f = u["fails"] + 1
            c.execute("UPDATE users SET fails=?, lock_until=? WHERE id=?", (0 if f >= 5 else f, time.time() + 300 if f >= 5 else 0, u["id"]))
            raise HTTPException(401, "PIN səhvdir")
        tok = secrets.token_urlsafe(24)
        c.execute("UPDATE users SET fails=0 WHERE id=?", (u["id"],)); c.execute("INSERT INTO sessions VALUES(?,?,?)", (tok, u["id"], time.time()))
        audit(c, u["id"], "giriş", {})
    return {"token": tok, "user": {"id": u["id"], "name": u["name"], "admin": u["admin"]}}

@app.post("/api/logout")
def logout(req: Request):
    with db() as c: c.execute("DELETE FROM sessions WHERE token=?", (req.headers.get("x-token", ""),))
    return {"ok": True}

# ---------- məlumat ----------
@app.get("/api/data")
def data(req: Request):
    u = user_of(req)
    with db() as c:
        q = lambda s: [dict(r) for r in c.execute(s)]
        return {"me": {"id": u["id"], "name": u["name"], "admin": u["admin"]},
                "users": q("SELECT id,name,admin,active FROM users"), "cats": q("SELECT * FROM cats ORDER BY ord,id"),
                "customers": q("SELECT * FROM customers"), "entries": q("SELECT * FROM entries ORDER BY d,id"),
                "cash": q("SELECT * FROM cash ORDER BY d,id"), "tpl": c.execute("SELECT v FROM settings WHERE k='tpl'").fetchone()[0],
                "shop_tel": SHOP_TEL, "today": today()}

@app.post("/api/customer")
async def customer(req: Request):
    u = user_of(req); b = await req.json()
    f = {k: b.get(k) for k in ("name", "nick", "tel", "cat", "lim", "note", "wa", "check_flag") if k in b}
    if "name" in f: f["name"] = (f["name"] or "").strip()
    with lock, db() as c:
        if b.get("id"):
            if not f: return {"ok": True}
            c.execute(f"UPDATE customers SET {','.join(k + '=?' for k in f)} WHERE id=?", (*f.values(), b["id"])); cid = b["id"]
            audit(c, u["id"], "müştəri düzəliş", {"id": cid, **f})
        else:
            if not f.get("name"): raise HTTPException(400, "ad lazımdır")
            f.setdefault("cat", c.execute("SELECT id FROM cats ORDER BY ord LIMIT 1").fetchone()[0])
            cur = c.execute(f"INSERT INTO customers({','.join(f)},token,created,uid) VALUES({','.join('?' * len(f))},?,?,?)",
                            (*f.values(), secrets.token_urlsafe(6), now().isoformat(timespec="seconds"), u["id"]))
            cid = cur.lastrowid; audit(c, u["id"], "yeni müştəri", {"id": cid, **f})
            if b.get("first"):
                c.execute("INSERT INTO entries(cuid,cid,amount,d,ts,uid,note) VALUES(?,?,?,?,?,?,?)",
                          (str(uuid.uuid4()), cid, float(b["first"]), b.get("d") or today(), now().isoformat(timespec="seconds"), u["id"], "ilk nisyə"))
    return {"ok": True, "id": cid}

@app.post("/api/customer/{cid}/newlink")
def newlink(cid: int, req: Request):
    u = user_of(req)
    with db() as c:
        c.execute("UPDATE customers SET token=? WHERE id=?", (secrets.token_urlsafe(6), cid)); audit(c, u["id"], "link yeniləndi", {"id": cid})
    return {"ok": True}

@app.post("/api/entry")
async def entry(req: Request):
    u = user_of(req); b = await req.json(); cu = b.get("cuid") or str(uuid.uuid4())
    with lock, db() as c:
        if c.execute("SELECT 1 FROM entries WHERE cuid=?", (cu,)).fetchone(): return {"ok": True, "dup": True}
        c.execute("INSERT INTO entries(cuid,cid,amount,d,ts,uid,note,expr,src) VALUES(?,?,?,?,?,?,?,?,?)",
                  (cu, b["cid"], float(b["amount"]), b.get("d") or today(), b.get("ts") or now().isoformat(timespec="seconds"), u["id"],
                   b.get("note", ""), b.get("expr", ""), b.get("src", "app")))
    return {"ok": True}

@app.post("/api/cash")
async def cash(req: Request):
    u = user_of(req); b = await req.json(); cu = b.get("cuid") or str(uuid.uuid4())
    with lock, db() as c:
        if c.execute("SELECT 1 FROM cash WHERE cuid=?", (cu,)).fetchone(): return {"ok": True, "dup": True}
        c.execute("INSERT INTO cash(cuid,amount,d,ts,uid,note) VALUES(?,?,?,?,?,?)",
                  (cu, float(b["amount"]), b.get("d") or today(), b.get("ts") or now().isoformat(timespec="seconds"), u["id"], b.get("note", "")))
    return {"ok": True}

@app.post("/api/void")
async def void(req: Request):
    u = user_of(req); b = await req.json(); t = "entries" if b.get("kind") == "entry" else "cash"
    with lock, db() as c:
        c.execute(f"UPDATE {t} SET void=1, void_uid=?, void_ts=?, void_why=? WHERE id=? AND void=0",
                  (u["id"], now().isoformat(timespec="seconds"), b.get("why", ""), b["id"]))
        audit(c, u["id"], "ləğv", {"t": t, "id": b["id"], "why": b.get("why", "")})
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
            if b.get("pin"):
                s = secrets.token_hex(8); c.execute("UPDATE users SET pin=?, salt=? WHERE id=?", (h(str(b["pin"]), s), s, b["id"]))
                c.execute("DELETE FROM sessions WHERE uid=?", (b["id"],))
        else:
            pin = str(b.get("pin", ""))
            if not b.get("name") or len(pin) != 4 or not pin.isdigit(): raise HTTPException(400, "ad və 4 rəqəmli PIN")
            s = secrets.token_hex(8); c.execute("INSERT INTO users(name,pin,salt) VALUES(?,?,?)", (b["name"].strip(), h(pin, s), s))
        audit(c, u["id"], "işçi", {k: v for k, v in b.items() if k != "pin"})
    return {"ok": True}

@app.post("/api/tpl")
async def tpl(req: Request):
    admin_of(req); b = await req.json()
    with db() as c: c.execute("INSERT OR REPLACE INTO settings VALUES('tpl',?)", (b["tpl"],))
    return {"ok": True}

@app.get("/api/audit")
def get_audit(req: Request):
    admin_of(req)
    with db() as c: return [dict(r) for r in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 300")]

@app.get("/api/export")
def export(req: Request):
    admin_of(req); f = backup(force=True)
    return FileResponse(f, filename=os.path.basename(f), media_type="application/octet-stream")

# ---------- səs ----------
MODEL = None
def model():
    global MODEL
    if MODEL is None:
        from faster_whisper import WhisperModel
        name = os.environ.get("QM_WHISPER", "large-v3-turbo")
        try: MODEL = WhisperModel(name, device="cuda", compute_type="float16")
        except Exception: MODEL = WhisperModel(name, device="cpu", compute_type="int8")
    return MODEL

@app.post("/api/voice")
async def voice(req: Request, audio: UploadFile = File(...)):
    user_of(req); raw = await audio.read()
    import numpy as np
    try:
        import imageio_ffmpeg; ff = imageio_ffmpeg.get_ffmpeg_exe()
    except Exception: ff = "ffmpeg"
    src = os.path.join(tempfile.gettempdir(), "qm_" + secrets.token_hex(4) + ".webm"); open(src, "wb").write(raw)
    try:
        pcm = subprocess.run([ff, "-loglevel", "error", "-i", src, "-ac", "1", "-ar", "16000", "-f", "f32le", "-"], capture_output=True, check=True).stdout
    finally: os.remove(src)
    with db() as c: names = ", ".join(r[0] for r in c.execute("SELECT name FROM customers WHERE active=1 LIMIT 120"))
    segs, _ = model().transcribe(np.frombuffer(pcm, np.float32), language="az", beam_size=5, vad_filter=True,
        initial_prompt="Nisyə, manat, ödədi, borcunu qaytardı, iyirmi beş manat. " + names)
    return {"text": " ".join(s.text.strip() for s in segs).strip()}

# ---------- müştərinin öz səhifəsi ----------
@app.get("/b/{token}", response_class=HTMLResponse)
def borc(token: str):
    with db() as c:
        cu = c.execute("SELECT * FROM customers WHERE token=? AND active=1", (token,)).fetchone()
        if not cu: return HTMLResponse("<h3 style='font-family:sans-serif'>Link köhnədir. Mağazadan yenisini istəyin.</h3>", 404)
        es = c.execute("SELECT amount,d,note FROM entries WHERE cid=? AND void=0 ORDER BY d DESC,id DESC", (cu["id"],)).fetchall()
    tot = sum(e["amount"] for e in es); e_ = html.escape
    rows = "".join(f"<div class=r><span>{datetime.date.fromisoformat(e['d']).strftime('%d.%m.%Y')} · {'Nisyə' if e['amount']>0 else 'Ödədiniz'}"
                   f"{(' · ' + e_(e['note'])) if e['note'] and e['note']!='ilk nisyə' else ''}</span><b class={'p' if e['amount']>0 else 'm'}>"
                   f"{'+' if e['amount']>0 else '−'}{abs(e['amount']):g} ₼</b></div>" for e in es) or "<p>Qeyd yoxdur.</p>"
    tel = f"<p class=n>Səhv görürsünüzsə mağazaya yaxınlaşın{(' · Tel: ' + e_(SHOP_TEL)) if SHOP_TEL else ''}.</p>"
    return f"""<!doctype html><html lang=az><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<meta name=robots content=noindex><title>{SHOP} · borc hesabı</title><style>
body{{margin:0;font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#eef4e8;color:#1b2a1b}}
header{{background:#1f4d22;color:#fff;padding:18px 16px;display:flex;gap:12px;align-items:center}}header img{{width:44px;height:44px;border-radius:10px;background:#fff}}
header b{{font-size:19px;display:block}}header small{{opacity:.85}}main{{padding:14px 16px;max-width:520px;margin:auto}}
.c{{background:#fff;border-radius:14px;padding:14px;margin:10px 0}}.t{{text-align:center}}.big{{font-size:38px;font-weight:800;color:{'#b3261e' if tot>0 else '#1d7a35'}}}
.r{{display:flex;justify-content:space-between;gap:10px;padding:11px 0;border-bottom:1px dashed #d4e0cc;font-size:15px}}.r:last-child{{border:0}}
.p{{color:#b3261e}}.m{{color:#1d7a35}}.n{{font-size:13px;color:#5a6b5a}}</style></head><body>
<header><img src="/img/icon-192.png" alt=""><div><b>{SHOP}</b><small>{e_(cu['name'])} · borc hesabı</small></div></header><main>
<div class="c t"><div class=n>Hazırkı borcunuz</div><div class=big>{tot:g} ₼</div><div class=n>Yenilənmə: {now().strftime('%d.%m.%Y %H:%M')}</div></div>
<div class=c>{rows}</div>{tel}<p class=n>🔒 Bu səhifə yalnız sizə məxsusdur, yalnız baxmaq üçündür.</p></main></body></html>"""

# ---------- nüsxə ----------
def backup(force=False):
    f = os.path.join(DATA, "backups", "qm_" + now().strftime("%Y%m%d") + ".db")
    if force or not os.path.exists(f):
        with db() as c:
            dst = sqlite3.connect(f + ".tmp"); c.backup(dst); dst.close(); os.replace(f + ".tmp", f)
        old = sorted(x for x in os.listdir(os.path.join(DATA, "backups")) if x.startswith("qm_"))
        for x in old[:-90]: os.remove(os.path.join(DATA, "backups", x))
        tg(f)
    return f

def tg(path):
    tok, chat = os.environ.get("QM_TG_TOKEN"), os.environ.get("QM_TG_CHAT")
    if not tok or not chat: return
    try:
        b = uuid.uuid4().hex; name = os.path.basename(path)
        body = (f"--{b}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat}\r\n--{b}\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n"
                f"🍎 {SHOP} — gündəlik nüsxə {now().strftime('%d.%m.%Y')}\r\n--{b}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{name}\"\r\n"
                f"Content-Type: application/octet-stream\r\n\r\n").encode() + open(path, "rb").read() + f"\r\n--{b}--\r\n".encode()
        urllib.request.urlopen(urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendDocument", data=body,
                               headers={"Content-Type": f"multipart/form-data; boundary={b}"}), timeout=120)
    except Exception as e: print("tg nüsxə xətası:", e)

def backup_loop():
    while True:
        try:
            if now().hour >= 23: backup()
        except Exception as e: print("nüsxə xətası:", e)
        time.sleep(600)

app.mount("/", StaticFiles(directory=os.path.join(HERE, "app"), html=True), name="app")

if __name__ == "__main__":
    threading.Thread(target=backup_loop, daemon=True).start()
    if os.environ.get("QM_PRELOAD", "1") == "1": threading.Thread(target=model, daemon=True).start()
    uvicorn.run(app, host=os.environ.get("QM_HOST", "0.0.0.0"), port=PORT, log_level="warning")
