#!/bin/bash
set -eu
p=$(dirname "$0")
out=$(mktemp -d work/ring025.XXXXXX)
python3 "$p/verify.py"
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-vault-address/probes/Cargo.toml --target-dir "$out"
rustc +1.95.0 --edition=2021 "$p/ring.rs" -L dependency="$out/debug/deps" --extern node115_vault_address_probes="$(echo "$out"/debug/deps/libnode115_vault_address_probes-*.rlib)" -o "$out/check"
"$out/check"
