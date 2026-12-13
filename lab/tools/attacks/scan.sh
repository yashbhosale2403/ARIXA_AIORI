#!/bin/sh
# Web scan: ask web01 for many files that should not exist (T1595).
STEP_TOTAL=1; . /lab/attacks/lib.sh
use_ip
AGENT=$(pick 1 "Mozilla/5.0 (compatible; Nikto/2.5.0)" "Mozilla/5.0 (compatible; LabScanner/1.0)" "gobuster/3.6" "Mozilla/5.0 (compatible; dirbuster)")
n=$(by_level "$(rand 5 7)" "$(rand 14 22)" "$(rand 35 50)")
step "Scanning web01 for hidden files ($n paths)"
for p in $(pick "$n" .env .git/config .git/HEAD admin/ backup.zip backup.tar.gz wp-login.php.bak config.old db.sql \
          phpmyadmin/ server-status .htpasswd old/ test/ admin.bak dump.sql .DS_Store web.config.bak \
          .svn/entries api/v1/debug console/ actuator/env actuator/heapdump .aws/credentials id_rsa \
          site.tar.gz private/ secret.txt staging/ dev/ .bash_history config.yml settings.py.bak \
          cgi-bin/test.cgi manager/html jenkins/ .vscode/sftp.json docker-compose.yml .npmrc logs/error.log); do
    hit "/$p"
    sleep 0.$(rand 1 6)
done
done_attack "scan finished"
