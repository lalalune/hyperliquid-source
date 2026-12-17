#!/usr/bin/env bash
set -euo pipefail
base=research/work-items/RE-001-node115-state-json-readers/harness
out=work/l1-vault-json152
mkdir -p "$out"
for run in first second; do
    root=$(mktemp -d "$out/$run.XXXXXX")
    h="$root/harness"
    cp -r "$base" "$h"
    sed -i 's@../../RE-001-@../../../../research/work-items/RE-001-@' "$h/Cargo.toml"
    sed -i 's@node-runtime/vendor/serde_json-1[.]0[.]154@global-constants/vendor/serde_json-1.0.152@g; s/1[.]0[.]154/1.0.152/g' "$h"/{Cargo.toml,Cargo.lock,l/Cargo.toml,b/Cargo.toml}
    build() {
        RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build --release --offline --locked -j4 \
          --config "profile.release.package.alt_state_decode.codegen-units=$1" \
          --manifest-path "$h/Cargo.toml" --target-dir "$root/build"
    }
    if [ "$run" = first ]; then
        sed -i 's/pub user_to_sub_accounts:/#[serde(rename="user_to_sub_accountX")] pub user_to_sub_accounts:/' "$h/l/src/exch.rs"
        build 12
        mkdir "$root/control"
        cp "$root"/build/release/deps/alt_state_decode_bin-*.rcgu.o "$root/control/"
        cp "$base/l/src/exch.rs" "$h/l/src/exch.rs"
    fi
    sed -i '/default = "default_lockup"/d' "$h/l/src/trackers.rs"
    build 12
    echo "$root" >"$out/$run.path"
done
