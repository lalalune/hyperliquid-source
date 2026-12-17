#!/usr/bin/env bash
set -euo pipefail
base=research/work-items/RE-001-i3925-vaults-user-state-json/harness
seq=research/work-items/RE-002-i3929-json-collect-seq-p10/harness/src/main.rs
out=work/l1-user-map
mkdir -p "$out"
for pass in first second; do
    dir=$(mktemp -d "$out/$pass.XXXXXX")
    cp -r "$base" "$dir/harness"
    cp -r src/global-constants/vendor/serde_json-1.0.152 "$dir/json"
    cp -r src/node115-risk-question-entry/vendor/itoa-1.0.11 "$dir/itoa"
    sed -i 's@../../../../src/global-constants/vendor/serde_json-1.0.152@../json@;s@../../../../src/node-runtime/vendor/itoa-1.0.19@../itoa@' "$dir/harness/Cargo.toml"
    sed -i '/name = "itoa"/,+1s/1.0.19/1.0.11/' "$dir/harness/Cargo.lock"
    sed -i '1599s/inline/inline(never)/;645s/inline/inline(always)/' "$dir/json/src/ser.rs"
    sed -i '133s/inline/inline(always)/' "$dir/itoa/src/lib.rs"
    (
        sed -n '3,54p;76,84p;95,147p;290,301p' "$seq"
        echo 'pub fn vaults() { both::<H160, super::VaultUserState>(); sizes!(H160,H256,u32); }'
    ) >"$dir/harness/src/maps.rs"
    sed -i '70,76s/inline(never)/inline(always)/' "$dir/harness/src/maps.rs"
    sed -i '/^fn main()/i mod maps;' "$dir/harness/src/main.rs"
    sed -i '/^fn main()/a maps::vaults();' "$dir/harness/src/main.rs"
    RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked -j4 --release \
      --manifest-path "$dir/harness/Cargo.toml" --target-dir "$dir/build" \
      --config profile.release.package.hl_node115_vaults_user_state.codegen-units=4
    echo "$dir" >"$out/$pass.path"
done
