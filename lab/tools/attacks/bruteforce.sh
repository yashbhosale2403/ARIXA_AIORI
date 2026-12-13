#!/bin/sh
# SSH password guessing that never gets in (T1110).
STEP_TOTAL=1; . /lab/attacks/lib.sh
use_ip
target=$(pick 1 bastion web01)
step "Guessing SSH passwords on $target"
guess "$target" root admin test oracle ubuntu deploy postgres git jenkins guest support pi ftp user
done_attack "brute force finished"
