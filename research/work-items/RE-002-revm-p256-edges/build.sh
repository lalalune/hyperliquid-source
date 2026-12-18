#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
p=research/work-items/RE-002-revm-41-dispatch
d=work/i25edges
h=research/work-items/RE-002-i3929-revm-alloy-ruint-tls-census/harness
mkdir "$d"
cp -R "$h"/{lib_ra,bin_ra,Cargo.toml} "$d/"
cp "$p/probe.lock" "$d/Cargo.lock"
sed -i 's/hl_i3929_ra_bin/revm_dispatch41/' "$d/bin_ra/Cargo.toml"
sed -i 's/\.with_db(DummyDb)$/.with_db(\&mut db)/; /let mut evm1 =/i\    let mut db = DummyDb;' "$d/lib_ra/src/lib.rs"
sed -i 's/=1.5.2/=1.6.1/;s/41.0.0", features/41.0.0", default-features = false, features/;s/"c-kzg"/"portable"/' "$d/lib_ra/Cargo.toml"
cp -R ~/.cargo/registry/src/*/revm-precompile-41.0.0 "$d/precompile"
cp -R ~/.cargo/registry/src/*/ecdsa-0.16.9 "$d/ecdsa"
sed -i '/^\[dependencies.secp256k1\]/,/^\[dependencies.sha2\]/{/^    "rand",$/d;}' "$d/precompile/Cargo.toml"
cat >> "$d/Cargo.toml" <<'EOF'

[patch.crates-io]
revm-precompile = { path = "precompile" }
ecdsa = { path = "ecdsa" }
EOF
flags=alloy-primitives/rand,revm/optional_balance_check,revm/optional_block_gas_limit,revm/optional_no_base_fee
echo 'subtle = { version = "=2.6.1", default-features = false }' >> "$d/lib_ra/Cargo.toml"
cargo +1.95.0 update --offline --manifest-path "$d/Cargo.toml" -p hl_i3929_ra_lib
for tag in base-17 base-13 base-14 hint-17; do
    if [ "$tag" = hint-17 ]; then flags=$flags,subtle/core_hint_black_box; fi
    for pass in a b; do
        out=$d/$tag$pass
        mkdir "$out"
        touch "$d/bin_ra/src/main.rs"
        cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --target-dir work/i16b --workspace \
            --features "$flags" --release --offline --locked --message-format=json \
            --config "profile.release.package.revm-precompile.codegen-units=${tag#*-}" >"$out/build.json"
        exe=$(find work/i16b/release/deps -samefile work/i16b/release/revm_dispatch41 -name "revm_dispatch41-*" -print)
        test -f "$exe"
        cp "$exe".{revm_precompile,p256,crypto_bigint}-*.o "$out/"
    done
done
