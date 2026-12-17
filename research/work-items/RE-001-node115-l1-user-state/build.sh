#!/usr/bin/env bash
set -euo pipefail
base=research/work-items/RE-001-i3925-vaults-user-state-json/harness
out=work/l1-user-state
mkdir -p "$out"
for pass in first second; do
    dir=$(mktemp -d "$out/$pass.XXXXXX")
    cp -r "$base" "$dir/harness"
    cp -r src/global-constants/vendor/serde_json-1.0.152 "$dir/json"
    sed -i 's@../../../../src/global-constants/vendor/serde_json-1.0.152@../json@' "$dir/harness/Cargo.toml"
    build() {
        RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked -j4 --release \
          --manifest-path "$dir/harness/Cargo.toml" --target-dir "$dir/build" \
          --config profile.release.package.hl_node115_vaults_user_state.codegen-units=4
    }
    sed -i '1599s/inline/inline(never)/' "$dir/json/src/ser.rs"
    if [ "$pass" = first ]; then
        build
        mkdir "$dir/control"
        cp "$dir"/build/release/deps/hl_node115_vaults_user_state-*.rcgu.o "$dir/control/"
    fi
    sed -i '645s/inline/inline(always)/' "$dir/json/src/ser.rs"
    build
    echo "$dir" >"$out/$pass.path"
done
