#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
p=$(dirname "$0")
d=work/i24joint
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
for tag in base-15 base-17 hint-15 late-15 latehint-15; do
    if [ "$tag" = late-15 ]; then
        sed -i 's/=1.18.0/=1.21.1/' "$d/lib_ra/Cargo.toml"
        cargo +1.95.0 update --manifest-path "$d/Cargo.toml" --offline -p ruint --precise 1.21.1
    fi
    cp ~/.cargo/registry/src/*/ecdsa-0.16.9/src/hazmat.rs "$d/ecdsa/src/"
    case $tag in
        *hint*) sed -i '/^    fn verify_prehashed(/i\    #[inline]' "$d/ecdsa/src/hazmat.rs";;
    esac
    for pass in a b; do
        out=$d/$tag$pass
        mkdir "$out"
        touch "$d/bin_ra/src/main.rs"
        cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --target-dir work/i16b --workspace \
            --features "$flags" --release --offline --locked --message-format=json \
            --config "profile.release.package.revm-precompile.codegen-units=${tag#*-}" >"$out/build.json"
        exe=$(find work/i16b/release/deps -samefile work/i16b/release/revm_dispatch41 -name "revm_dispatch41-*" -print)
        test -f "$exe"
        cp "$exe".{revm_precompile,hl_i3929_ra_lib,secp256k1,secp256k1_sys}-*.o "$out/"
        cp "$exe" "$out/linked"
        cp "$d"/{lib_ra/Cargo.toml,Cargo.lock,ecdsa/src/hazmat.rs} "$out/"
    done
done
