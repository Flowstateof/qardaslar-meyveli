#!/usr/bin/env python3
"""Nəzarət hesabatı: @ClaudeFlowstateBot, yalnız Zaminin çatına. alert = bərpa xəbəri, periodic = 30 dəqiqəlik hesabat, remind = Hetzner ödənişindən 5 gün əvvəl."""
import calendar, json, os, shutil, subprocess, sys, time, urllib.request
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

D = "/var/log/qardaslar-watch"   # yalnız root yazır
LOG = os.environ.get("LOG", D + "/watchdog.log")
CHK = os.environ.get("CHK", D + "/watch_checks.log")
STATE = os.environ.get("STATE", D + "/watch_state.json")
SITE = os.environ.get("SITE", "https://qardaslar.duckdns.org/")
S = os.environ.get("S", "qardaslar")
CHAT = "7786387942"
KEYF = os.environ.get("KEYF", "/etc/qardaslar-bot.token")   # bot_acari.py köçürür
DAYF = os.environ.get("DAYF", "/etc/qardaslar-odenis.day")   # ayın neçəsi: faktura günü
TZ = ZoneInfo("Asia/Baku")
hm = lambda t: datetime.fromtimestamp(t, TZ).strftime("%H:%M")


def lines(p):
    try:
        with open(p, encoding="utf-8") as f: return f.read().splitlines()
    except FileNotFoundError: return []


def send(text, silent):
    if os.environ.get("DRY"): print(("[səssiz] " if silent else "[səsli] ") + text); return
    with open(KEYF) as f: tok = f.read().strip()
    body = json.dumps({"chat_id": CHAT, "text": text[:4000], "disable_notification": silent,
                       "link_preview_options": {"is_disabled": True}}).encode()
    r = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=15) as x: assert json.load(x)["ok"]


def remind(today):
    try:
        with open(DAYF) as f: day = int(f.read())
    except FileNotFoundError: return
    d = today + timedelta(days=5)
    if d.day == min(day, calendar.monthrange(d.year, d.month)[1]):
        send(f"🔔 Server ödənişi: 5 gün sonra, {d:%d.%m.%Y}, Hetzner faktura günüdür.\nFaktura balansdan çıxılır. Balansa bax, azdırsa artır: https://accounts.hetzner.com/invoice/credit", False)


def site_ok():
    for i in range(3):
        try:
            with urllib.request.urlopen(SITE, timeout=10) as r:
                if r.status == 200: return True
        except Exception: pass
        if i < 2: time.sleep(5)
    return False


def main(mode):
    if mode == "remind": return remind(datetime.now(TZ).date())
    if mode == "say": return send(sys.argv[2], False)
    try:
        with open(STATE) as f: st = json.load(f)
    except (FileNotFoundError, ValueError): st = {}
    now, log = int(time.time()), lines(LOG)
    new = log[st.get("sent", 0):]
    if mode == "alert":
        if not new: return
        down = "HƏLƏ İŞLƏMİR" in new[-1]
        if down and now - st.get("alert", 0) < 600: return   # davam edən nasazlıqda 10 dəqiqədən bir
        send(("🔴 SERVER: Qardaşlar Meyvəli işləmir, bərpa alınmadı\n" if down else "🟠 SERVER: Qardaşlar Meyvəlidə problem oldu, özü düzəldi\n") + "\n".join(new[-10:]), False)
        st["alert"] = now
    else:
        chk = [x.split() for x in lines(CHK)]
        since = st.get("last") or (int(chk[0][0]) if chk else now)
        part = [x for x in chk if int(x[0]) > since or not st.get("last")]
        bad, missed = sum(x[1] != "ok" for x in part), (now - since) // 60 - len(part)
        pid = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", S], capture_output=True, text=True).stdout.strip()
        try: fd = len(os.listdir(f"/proc/{pid}/fd")) if pid != "0" else 0
        except OSError: fd = 0
        u = shutil.disk_usage("/"); disk = round(u.used * 100 / (u.used + u.free))
        site, warn = site_ok(), []
        if not site: warn.append("sayt ünvanından açılmır")
        if bad: warn.append(f"{bad} yoxlamada problem tapıldı")
        if missed > 3: warn.append(f"təxminən {missed} dəqiqə yoxlama olmayıb")
        if fd > 200: warn.append("açıq fayl çoxalır")
        if disk >= 90: warn.append("disk dolur")
        t = f"{'⚠️' if warn or new else '✅'} SERVER: Qardaşlar Meyvəli, {hm(since)}–{hm(now)}\n{len(part)} yoxlama, " + ("; ".join(warn) if warn else "problem yoxdur" if not new else "bərpa olub")
        t += f"\nSayt {'açılır' if site else 'AÇILMIR'}, açıq fayl {fd}, disk {disk}%"
        if new: t += "\n" + "\n".join(new[-10:])
        send(t, not (warn or new))
        st["last"] = now
        with open(CHK + ".tmp", "w") as f: f.writelines(" ".join(x) + "\n" for x in chk if int(x[0]) > now - 86400)
        os.replace(CHK + ".tmp", CHK)
    st["sent"] = len(log)
    with open(STATE + ".tmp", "w") as f: json.dump(st, f)
    os.replace(STATE + ".tmp", STATE)


if __name__ == "__main__":
    try: main(sys.argv[1])
    except Exception as e:   # xəta mətnində token ola bilər
        print("hesabat göndərilmədi:", type(e).__name__, getattr(e, "code", "")); sys.exit(1)
