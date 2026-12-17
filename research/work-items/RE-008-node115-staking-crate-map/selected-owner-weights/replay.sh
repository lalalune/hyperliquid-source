#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
s=src/node115-staking
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
p=$(dirname "$0")
sha256sum "$elf" "$s"/src/snapshot.rs "$s"/tests/owner_weights.rs "$s"/Cargo.lock
rustc -V; cargo -V; python3 -V; objdump --version|head -1
readelf -wf "$elf" | grep -E 'pc=0+(3d5d540|4224b30|3f18ba0|3bcc5b0)\.\.'
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 3d5d540 3d5daa8 | grep -E '3d5d61[37]|3d5d8[d-f]|3d5d91[5e]'
dump 4224b30 42258c8 | awk '/4224d7|4224d84|4224e6|4224e7|4224e9|4224f0|422508|422515|42257b|42257c/ || ($1>="4225270:" && $1<"42252df:") || ($1>="4225380:" && $1<"422541c:") || ($1>="42254aa:" && $1<"4225500:") || ($1>="4225713:" && $1<"4225740:")'
dump 3f18ba0 3f18c9f |grep -E '3f18c(01|26|34|46)'
tmp=$(mktemp -d work/owner.XXXXXX)
cargo build --offline --locked --release --manifest-path "$s/Cargo.toml"
rustc --edition 2024 -O "$p/driver.rs" --extern node115_staking="$s/target/release/libnode115_staking.rlib" -L dependency="$s/target/release/deps" -o "$tmp/driver"
python3 "$p/check.py" "$elf" "$tmp/driver"
cargo test --offline --locked --manifest-path "$s/Cargo.toml" -- --test-threads=1 2>&1|grep -E '^test (result|zero_selection|protected_adjustment|checked_prefix)'
