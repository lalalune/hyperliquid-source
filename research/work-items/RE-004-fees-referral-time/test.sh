#!/usr/bin/env bash
set -eu
d=work/referral-time/a
lib="$d/harness/src/main.rs"
if ! grep -q 'fn referred_user_time()' "$lib"; then
    cat "$(dirname "$0")/checks.rs" >>"$lib"
fi
RUSTFLAGS='-C save-temps' cargo +1.95.0 test --offline --locked -j4 --release \
    --manifest-path "$d/harness/Cargo.toml" --target-dir "$d/out" --bin hl_node115_stake_rmp -- --exact referred_user_time
