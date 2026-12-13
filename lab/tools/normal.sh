#!/bin/sh
# Normal background activity, so the attack has to be found among ordinary traffic.
# Admins log in from the office host (this container) to every server; users browse web01.
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o PreferredAuthentications=password -o ConnectTimeout=5 -o LogLevel=ERROR"
PW='Adm1n-Lab-Only!'
# The Live Lab page's speed slider writes a multiplier here (1 = normal, 2 = twice as fast).
# The traffic stays the same, only the pauses between requests get shorter or longer.
SPEED_FILE=/tmp/arixa_speed
pause() {
    sleep "$(awk -v b="$1" -v s="$(cat "$SPEED_FILE" 2>/dev/null)" \
        'BEGIN { if (s + 0 <= 0) s = 1; printf "%.3f", b / s }')"
}
admin_round() {
    for h in web01 bastion db01; do
        sshpass -p "$PW" ssh $SSHOPT admin@$h 'sudo /usr/bin/uptime > /dev/null' 2>/dev/null
    done
}
# First logins right away (with retries while sshd starts), so these are known habits
# long before any attack happens.
for i in 1 2 3 4 5 6 7 8 9 10; do
    sshpass -p "$PW" ssh $SSHOPT admin@db01 true 2>/dev/null && break
    sleep 2
done
admin_round
n=0
while true; do
    for p in / /index.html /about /products /index.html /; do
        curl -s -o /dev/null -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/133.0" "http://web01$p"
        pause 2
    done
    n=$((n + 1))
    [ $((n % 5)) -eq 0 ] && admin_round
done
