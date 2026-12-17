#!/usr/bin/env bash
set -euo pipefail
base=research/work-items/RE-008-alt-vault-oracle-meta/harness
out=work/l1-vault-lockup
mkdir -p "$out"
for run in first second; do
    root=$(mktemp -d "$out/$run.XXXXXX")
    h="$root/harness"
    cp -r "$base" "$h"
    src="$h/l/src/trackers.rs"
    sed -i 's/Parent(VaultParentData),/Parent { #[serde(rename = "childAddresses")] child_addresses: BTreeSet<User> },/' "$src"
    build_vault() {
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
          cargo +1.95.0 build --release --offline --locked -j4 --manifest-path "$h/Cargo.toml" --target-dir "$root/build"
    }
    if [ "$run" = first ]; then
        build_vault
        mkdir "$root/default"
        cp "$root"/build/release/deps/alt_state_decode_bin-*.rcgu.o "$root/default/"
    fi
    sed -i '/default = "default_lockup"/d' "$src"
    build_vault
    echo "$root" >"$out/$run.path"
done
