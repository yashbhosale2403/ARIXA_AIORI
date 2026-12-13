#!/bin/sh
# SSH password guessing that ends with the right password (T1110 then T1078).
STEP_TOTAL=2; . /lab/attacks/lib.sh
use_ip
target=$(pick 1 bastion web01)
step "Guessing SSH passwords on $target"
guess "$target" root admin deploy test ubuntu oracle git
step "Trying the leaked password for $CREDS_USER"
break_in "$target" 'echo "logged in to $(hostname) as $(whoami)"'
done_attack "break-in finished"
