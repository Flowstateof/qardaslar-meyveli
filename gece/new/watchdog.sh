#!/bin/bash
# Sayt 3 dəfə cavab verməsə və ya açıq fayl MAX-ı keçsə, xidməti yenidən başladır. Dayandırmaq: systemctl disable --now qardaslar-watch.timer
export S=${S:-qardaslar} LOG=${LOG:-/var/log/qardaslar-watch/watchdog.log} CHK=${CHK:-/var/log/qardaslar-watch/watch_checks.log}
URL=${URL:-http://127.0.0.1:8790/api/users}; MAX=${MAX:-1000}; REPORT=${REPORT:-/opt/qardaslar/tg_report.py}
up() { [ "$(curl -s -m 8 -o /dev/null -w '%{http_code}' "$URL")" = 200 ]; }
why=""
up || { sleep 5; up; } || { sleep 5; up; } || why="sayt cavab vermir"
n=$(ls "/proc/$(systemctl show -p MainPID --value "$S")/fd" 2>/dev/null | wc -l)
[ "$n" -gt "$MAX" ] && why="açıq fayl çoxdur"
echo "$(date +%s) $([ -z "$why" ] && echo ok || echo bad)" >> "$CHK"
if [ -z "$why" ]; then
  tail -n 1 "$LOG" 2>/dev/null | grep -q "HƏLƏ İŞLƏMİR" || exit 0
  echo "$(TZ=Asia/Baku date '+%F %T') sayt yenidən cavab verir - bərpa olundu" >> "$LOG"
  timeout 30 python3 "$REPORT" alert; exit 0
fi
systemctl restart "$S"
r="HƏLƏ İŞLƏMİR"; for i in 1 2 3 4 5 6 7 8 9 10; do sleep 1; up && { r="bərpa olundu"; break; }; done
echo "$(TZ=Asia/Baku date '+%F %T') RESTART: $why (açıq fayl: $n) - $r" >> "$LOG"
timeout 30 python3 "$REPORT" alert
exit 0
