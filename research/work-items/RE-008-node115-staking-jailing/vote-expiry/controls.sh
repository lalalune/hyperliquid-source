#!/usr/bin/env bash
set -euo pipefail
s=src/node115-staking
tmp=$(mktemp -d work/vote-controls.XXXXXX)
copy="$tmp/node115-staking"
mkdir "$copy"
cp -r "$s"/{Cargo.toml,Cargo.lock,src,tests} "$copy/"
for dep in $(awk -F'"' '/^name = / {print $2}' "$s/Cargo.lock"); do
    if [ "$dep" != node115-staking ]; then ln -s "$PWD/src/$dep" "$tmp/$dep"; fi
done
export CARGO_TARGET_DIR="$tmp/target"
for change in equality per-voter; do
    echo "$change"
    cp "$s/src/jailing.rs" "$copy/src/jailing.rs"
    if [ "$change" = equality ]; then
        sed -i '/pending.retain/s/until > now/until >= now/' "$copy/src/jailing.rs"
    else
        sed -i '/pending.retain/c\    pending.retain(|_, votes| { votes.retain(|_, until| *until > now); !votes.is_empty() });' "$copy/src/jailing.rs"
    fi
    grep 'pending.retain' "$copy/src/jailing.rs"
    rc=0
    cargo +stable test --locked --offline --quiet --manifest-path "$copy/Cargo.toml" --test live_jailing vote_expiry_changes || rc=$?
    echo exit=$rc
    test "$rc" = 101
done
