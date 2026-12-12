#!/bin/bash
# 09.12.2026 02:00 (Bakı): gücləndirmə işləri. Nəsə alınmasa, özü əvvəlki vəziyyətə qaytarır.
set -u
APP=${APP:-/opt/qardaslar}; S=${S:-qardaslar}; PORT=${PORT:-8790}; RUNAS=${RUNAS:-qardaslar}
UNIT=/etc/systemd/system/$S.service; ENVF=${ENVF:-/etc/$S.env}; LOGD=${LOGD:-/var/log/qardaslar-watch}
MAINT=${MAINT:-/run/qardaslar-texniki}; TIMERS=${TIMERS-"qardaslar-watch.timer qardaslar-report.timer"}
SAY=${SAY:-1}; HOLD=${HOLD:-90}; NEW=$APP/gece/new
say() { echo "$1"; [ "$SAY" = 1 ] && timeout 40 python3 "$NEW/tg_report.py" say "$1"; return 0; }
code() { curl -s -m 8 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT$1"; }
wait_up() { for i in $(seq 1 30); do sleep 1; [ "$(code /api/users)" = 200 ] && return 0; done; return 1; }

cd "$APP" || exit 1
md5sum -c --quiet gece/base.md5 || { say "⚠️ SERVER: gecə işləri edilmədi, çünki proqramın faylları sonradan dəyişib. Heç nəyə toxunulmadı."; exit 1; }
B=$APP/old_$(date +%Y%m%d_%H%M%S)_gece; mkdir -m 700 "$B" || exit 1
cp -p server.py tg_report.py watchdog.sh "$B/" && cp -a app "$B/app" && cp -p "$UNIT" "$B/unit" &&
python3 -c "import sqlite3,sys;a=sqlite3.connect('data/qm.db');b=sqlite3.connect(sys.argv[1]);a.backup(b);b.close();a.close()" "$B/qm.db" || { say "⚠️ SERVER: gecə işləri edilmədi, nüsxə alınmadı. Heç nəyə toxunulmadı."; exit 1; }

OK=0; STEP="başlanğıc"
finish() {
  if [ "$OK" != 1 ]; then
    set +e
    cp -p "$B/server.py" "$B/tg_report.py" "$B/watchdog.sh" .; cp -a "$B/app/." app/; cp -p "$B/unit" "$UNIT"
    rm -f "$UNIT.d/hardening.conf" "$ENVF"; chown -R root:root data
    systemctl daemon-reload; systemctl restart "$S"
    if wait_up; then r="Əvvəlki vəziyyət qaytarıldı, sayt işləyir."; else r="SAYT AÇILMIR, dərhal baxmaq lazımdır."; fi
    say "⚠️ SERVER: gecə gücləndirmə işi alınmadı (addım: $STEP). $r"
  fi
  rm -f "$MAINT"
  [ -z "$TIMERS" ] || systemctl start $TIMERS
}
trap finish EXIT
set -e
[ -z "$TIMERS" ] || systemctl stop $TIMERS
: > "$MAINT"; chmod 644 "$MAINT"

STEP="faylların yazılması"
install -m 644 "$NEW/server.py" server.py
install -m 644 "$NEW/app/index.html" app/index.html
install -m 644 "$NEW/app/sw.js" app/sw.js
install -m 755 "$NEW/tg_report.py" tg_report.py
install -m 755 "$NEW/watchdog.sh" watchdog.sh
mkdir -p "$LOGD"; chmod 755 "$LOGD"
for f in watchdog.log watch_checks.log watch_state.json; do [ -f "data/$f" ] && cp -p "data/$f" "$LOGD/$f"; done

STEP="məhdud istifadəçi"
id "$RUNAS" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$RUNAS"
chmod -R a+rX app; chmod a+r server.py
chown -R "$RUNAS": data; chmod 700 data
chmod 700 "$APP"/old_* 2>/dev/null || true
if grep -q '^Environment=GEMINI_API_KEY=' "$UNIT"; then
  (umask 077; sed -n 's/^Environment=\(GEMINI_API_KEY=.*\)$/\1/p' "$UNIT" > "$ENVF")
  sed -i '/^Environment=GEMINI_API_KEY=/d' "$UNIT"
fi
mkdir -p "$UNIT.d"
cat > "$UNIT.d/hardening.conf" <<CONF
[Service]
User=$RUNAS
Group=$RUNAS
EnvironmentFile=-$ENVF
Environment=QM_MAINT=$MAINT
Environment=HOME=/tmp
StandardOutput=journal
StandardError=journal
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ReadWritePaths=$APP/data
CONF

STEP="yenidən başlatma"
systemctl daemon-reload; since=$(date '+%Y-%m-%d %H:%M:%S'); systemctl restart "$S"; wait_up

STEP="yoxlama"
[ "$(ps -o user= -p "$(systemctl show -p MainPID --value "$S")" | tr -d ' ')" = "$RUNAS" ]
for p in / /index.html /sw.js /img/icon-192.png /api/status; do [ "$(code $p)" = 200 ]; done
curl -s -m 8 "http://127.0.0.1:$PORT/api/status" | grep -q '"maint":true'
[ "$(curl -s -m 15 -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"uid":0,"pin":"0"}' "http://127.0.0.1:$PORT/api/login")" = 400 ]
runuser -u "$RUNAS" -- env HOME=/tmp QM_DATA="$APP/data" venv/bin/python3 -B -c "
import sys, subprocess; sys.path.insert(0, '.'); import server as s, imageio_ffmpeg
d = s.today(); assert s.report_pdf('gun', d)[0][:4] == b'%PDF'; s.make_docx(s.report_data({'admin': 1, 'name': 't'}, 'gun', d))
s.sset(gece_yoxlama=d); s.backup(True)
subprocess.run([imageio_ffmpeg.get_ffmpeg_exe(), '-version'], check=True, capture_output=True)"
sleep "$HOLD"
[ "$(code /api/users)" = 200 ]
[ "$(systemctl show -p NRestarts --value "$S")" = 0 ]
if journalctl -u "$S" --since "$since" --no-pager -o cat | grep -qE "Traceback|Permission denied|readonly database"; then false; fi
OK=1
say "✅ SERVER: gecə gücləndirmə işləri uğurla bitdi. Proqram indi məhdud istifadəçi ilə işləyir, PIN cəhdlərinə ünvan limiti var, zəif yerlər bağlandı, Gemini açarı gizli fayla köçürüldü. Sayt işləyir."
