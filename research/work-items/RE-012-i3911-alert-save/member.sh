#!/usr/bin/env bash
# Run after build.py has prepared the derived writer and allocator.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
w=$(cd "$1" && pwd)
export RUSTFLAGS=-Csave-temps CARGO_PROFILE_RELEASE_PANIC=unwind
export CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path src/net-utils/Cargo.toml \
    --features rate-files,serde_json/raw_value,serde_json/unbounded_depth --target-dir "$w/net"
deps="$w/net/release/deps"
alloc="$w/locked/release/deps"
# Match the 0.8.14 dependency used in the unsigned writer census.
# Compile the vendored adapter against the same serde as the JSON root.
cargo +1.95.0 build --offline --locked --release -j4 -p rmp --target-dir "$w/rmp" \
    --manifest-path src/node115-risk-settled-rmp/Cargo.toml
rmp="$w/rmp/release/deps"
rmp_lib=("$rmp/librmp-"*.rlib)
byteorder=("$deps/libbyteorder-"*.rlib)
serde=("$deps/libserde-"*.rlib)
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pic \
    -L dependency="$deps" -L dependency="$rmp" --crate-name rmp_serde --crate-type=rlib \
    -Clinker-plugin-lto --out-dir "$w/rmp" --extern "rmp=${rmp_lib[0]}" \
    --extern "byteorder=${byteorder[0]}" --extern "serde=${serde[0]}" -Ccodegen-units=16 \
    src/node-runtime/vendor/rmp-serde-1.3.0/src/lib.rs
for variant in rmp14 joint pairs scalar; do
    out="$w/$variant"
    mkdir "$out"
    cp "$w/derive3/model.rs" "$out/model.rs"
    if [[ $variant == joint || $variant == rmp14 ]]; then
        sed -i -e 's/fn savep<T: Serialize>/fn savep/' -e 's/value: \&T,/value: \&AlertConfig,/' \
            -e 's/to_vec_named(value)/to_vec_named(\&Named(value))/' "$out/model.rs"
        cat "$p/member.rs" >>"$out/model.rs"
        echo "struct Named<'a>(&'a AlertConfig);" >>"$out/model.rs"
        sed -e "s/for AlertConfig/for Named<'_>/" -e 's/self.bucket/self.0.bucket/' \
            "$p/serialize.rs" >>"$out/model.rs"
    elif [[ $variant == pairs ]]; then
        cat "$p/member.rs" >>"$out/model.rs"
    else
        sed 's/Vec<(u64, u64)>/u64/' "$p/member.rs" >>"$out/model.rs"
    fi
    sed 's/pretty as \*const (),/pretty as *const (), numbers as *const (),/' "$w/derive3/driver.rs" >"$out/driver.rs"
    args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Crelocation-model=pic
          -L dependency="$deps" -L dependency="$alloc" --out-dir "$out")
    for lib in anyhow serde serde_json; do
        libs=("$deps/lib$lib-"*.rlib)
        args+=(--extern "$lib=${libs[0]}")
    done
    if [[ $variant == rmp14 ]]; then
        args+=(-L dependency="$w/rmp" -L dependency="$rmp" --extern "rmp_serde=$w/rmp/librmp_serde.rlib")
    else
        adapter=("$deps/librmp_serde-"*.rlib)
        args+=(--extern "rmp_serde=${adapter[0]}")
    fi
    jem=("$alloc/libtikv_jemallocator-"*.rlib)
    args+=(--extern "tikv_jemallocator=${jem[0]}")
    rustc +1.95.0 "${args[@]}" --crate-name transport_savep --crate-type=rlib -Clinker-plugin-lto \
        "$p/../RE-012-i3911-a-savep/boundary.rs"
    args+=(--extern "transport_savep=$out/libtransport_savep.rlib" -L dependency="$out")
    rustc +1.95.0 "${args[@]}" --crate-type=rlib -Clinker-plugin-lto "$out/model.rs"
    rustc +1.95.0 "${args[@]}" --extern "model=$out/libmodel.rlib" -Clto=thin -Cllvm-args=-threads=4 \
        -Csave-temps -Crelocation-model=pie "$out/driver.rs"
done
