#!/bin/sh
# Starts one lab server. ROLE=web also runs nginx. The agent streams the logs to ARIXA.
set -e
: "${LAB_HOST:=$(hostname)}"
echo "$TZ" > /etc/timezone 2>/dev/null || true
python3 /lab/syslogd.py &
sleep 0.5
/usr/sbin/sshd
FOLLOW="--follow /var/log/auth.log=${LAB_HOST}/auth.log"
if [ "$ROLE" = "web" ]; then
    mkdir -p /var/log/nginx && rm -f /var/log/nginx/access.log && touch /var/log/nginx/access.log
    nginx
    FOLLOW="$FOLLOW --follow /var/log/nginx/access.log=${LAB_HOST}/access.log"
fi
echo "[lab] $LAB_HOST up (TZ=$TZ, clock offset ${CLOCK_OFFSET_SECONDS:-0} s)"
exec python3 -u /lab/arixa_agent.py --host "$LAB_HOST" $FOLLOW
