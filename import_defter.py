"""Nisyə dəftərini (tools/dukan/data/defter/_oxunus.jsonl) Qardaşlar Meyvəli bazasına köçürür.
YALNIZ sahibkar "əlavə et" deyəndə işə salınır:  python import_defter.py [--data QOVLUQ] [--tarix 2026-12-01]
Hər müştəri üçün bir başlanğıc nisyə yazısı yaradır (src=defter). Təkrar işə salınsa eyni adı ikinci dəfə yaratmır."""
import os, sys, json, sqlite3, secrets, uuid, argparse, datetime
sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(); ap.add_argument("--data", default=os.path.join(HERE, "data")); ap.add_argument("--tarix", default=datetime.date.today().isoformat())
a = ap.parse_args()
SRC = os.path.join(HERE, "..", "dukan", "data", "defter", "_oxunus.jsonl")
L = [json.loads(l) for l in open(SRC, encoding="utf-8")]
L = [x for x in L if "skip" not in x and "merge" not in x and "dup" not in x and x.get("name") and (x.get("total") or 0) > 0]
os.environ["QM_DATA"] = a.data; sys.path.insert(0, HERE); import server  # cədvəlləri yaradır
c = sqlite3.connect(os.path.join(a.data, "qm.db"))
cats = {n: i for i, n in c.execute("SELECT id,name FROM cats")}
CAT = {"Hərbiçi": cats.get("Hərbiçilər"), "Kənd": cats.get("Kənd camaatı")}
r = c.execute("SELECT id FROM users WHERE admin=1").fetchone(); uid = r[0] if r else None
ts = datetime.datetime.now().isoformat(timespec="seconds"); n = 0
for x in L:
    if c.execute("SELECT 1 FROM customers WHERE name=?", (x["name"],)).fetchone(): continue
    cur = c.execute("INSERT INTO customers(name,tel,cat,token,created,uid,check_flag,note) VALUES(?,?,?,?,?,?,?,?)",
                    (x["name"], x.get("tel", ""), CAT[x["cat"]], secrets.token_urlsafe(6), ts, uid, int(bool(x.get("check"))), x.get("why", "") or ""))
    c.execute("INSERT INTO entries(cuid,cid,amount,d,ts,uid,note,src) VALUES(?,?,?,?,?,?,?,?)",
              (str(uuid.uuid4()), cur.lastrowid, round(float(x["total"]), 2), a.tarix, ts, uid, "dəftərdən köçürülüb", "defter"))
    n += 1
c.commit(); print("köçürüldü:", n, "müştəri")
