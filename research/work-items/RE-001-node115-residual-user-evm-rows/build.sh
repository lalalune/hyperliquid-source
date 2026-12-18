#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-006-node115-orderbook-twap-writers
for mode in isolated stock; do
    r=$1/$mode
    mkdir -p "$r"
    cp -R "$base/harness" "$r/"
    sed -i 's|../../RE-012-|../../../../research/work-items/RE-012-|g' "$r/harness/Cargo.toml"
    if [ "$mode" = isolated ]; then
        cp -R src/node115-db/vendor/rmp-0.8.14 "$r/rmp"
        sed -i 's|../../../../src/node115-db/vendor/rmp-0.8.14|../rmp|' "$r/harness/Cargo.toml"
        # Keep the generic marker conversion out of line while allowing
        # the string encoder to fold constant fixstr tags at its call sites.
        sed -i '98s/inline/inline(always)/' "$r/rmp/src/marker.rs"
        sed -i '52s/marker.to_u8()/convert::<W>(marker)/' "$r/rmp/src/encode/mod.rs"
        cat >>"$r/rmp/src/encode/mod.rs" <<'RS'
#[inline(never)]
fn convert<W>(m: Marker) -> u8 { m.to_u8() }
RS
        sed -i -e 's/{write_marker, RmpWrite}/RmpWrite/' \
            -e 's/write_marker(wr, marker)?;/wr.write_u8(marker.to_u8()).map_err(ValueWriteError::InvalidMarkerWrite)?;/' \
            "$r/rmp/src/encode/str.rs"
    fi
    cargo +1.95.0 rustc --release --offline --locked -j 4 --target-dir "$r/target" \
        --bin named --manifest-path "$r/harness/Cargo.toml" -- -Ccodegen-units=16
    d=$r/target/release/deps
    args=()
    for dep in rmp rmp_serde chrono serde; do
        files=("$d/lib$dep"-*.rlib)
        test "${#files[@]}" = 1
        args+=(--extern "$dep=${files[0]}")
    done
    rustc +1.95.0 -O --edition=2021 -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=4 \
        -Csave-temps -Clinker=true -Ldependency="$d" "${args[@]}" --crate-name=opt \
        --out-dir="$r" -Ccodegen-units=16 "$p/rows.rs"
    nm -S -C "$r"/opt.opt*.rcgu.o | grep ' T .*opt::Timed'
done
