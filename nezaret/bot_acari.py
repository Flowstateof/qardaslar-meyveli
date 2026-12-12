"""@ClaudeFlowstateBot açarını .env-dən Qardaşlar serverinə köçürür (yalnız root oxuya bilir) və sınaq mesajı göndərir. Açar heç yerdə çap edilmir.
  python bot_acari.py          # köçür və sına
  python bot_acari.py sil      # açarı serverdən sil"""
import os, re, subprocess, sys
if sys.stdout: sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
SSH = ["ssh", "-i", os.path.expanduser(r"~\.ssh\id_ed25519_hetzner"), "-o", "ConnectTimeout=15", "root@2.29.162.174"]
KEYF = "/etc/qardaslar-bot.token"

def run(cmd, data=b""):
    r = subprocess.run(SSH + [cmd], input=data, capture_output=True)
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace").strip()

if sys.argv[1:] == ["sil"]:
    code, out = run(f"rm -f {KEYF}"); print("Açar serverdən silindi." if code == 0 else "Alınmadı: " + out); sys.exit(code)

tok = ""
with open(os.path.join(ROOT, ".env"), encoding="utf-8") as f:
    for line in f:
        if line.split("=", 1)[0].strip() == "TELEGRAM_CLAUDE_BOT_TOKEN": tok = line.split("=", 1)[1].strip().strip("\"'")
if not re.fullmatch(r"\d{5,}:[\w-]{30,}", tok): sys.exit("Claude Flowstate botunun açarı .env-də tapılmadı.")
code, out = run(f"umask 077; cat > {KEYF}.new && mv {KEYF}.new {KEYF}", tok.encode())
if code: sys.exit("Köçürmək alınmadı: " + out)
code, out = run("python3 /opt/qardaslar/tg_report.py periodic")
print("Hazırdır: açar serverdədir, Telegram-a mesaj getdi." if code == 0 else "Açar köçdü, amma mesaj getmədi: " + out); sys.exit(code)
