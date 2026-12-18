set -eu
p=$(dirname "$0")
h=research/work-items/RE-001-i3917-bridge-retain-predicates/probe
alt=research/work-items/RE-011-alt-evm-decoders/harness
d=work/evm-pool-queue
for label in first second negative; do
    out=$d/$label
    mkdir -p "$out"
    target=$out/target
    if [ "$label" = negative ]; then
        target=$d/first/target
        sed 's/\.min(/.max(/g' "$p/probe.rs" > "$out/probe.rs"
    else
        cp "$p/probe.rs" "$out/"
        cargo +1.95.0 build --release --offline --locked -j4 -p support \
            --manifest-path "$h/Cargo.toml" --target-dir "$target"
        cargo +1.95.0 build --release --offline --locked -j4 -p alt_evm_decode --features bytes-seq \
            --manifest-path "$alt/Cargo.toml" --target-dir "$target/evm"
    fi
    deps=$target/release/deps
    evm=$target/evm/release/deps
    cat src/node115-base/src/l1_map.rs research/work-items/RE-008-staking-vote-locks-4221ca0/rows.rs > "$out/map.rs"
    cat "$p/order.rs" research/work-items/RE-001-node115-heap-rows/grow.rs > "$out/order.rs"
    build_probe() {
        rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 \
            --remap-path-prefix="$out=probe" -Cllvm-args=-threads=3 --out-dir "$out" \
            -L dependency="$deps" -L dependency="$evm" \
            --extern alt_evm_decode="$(echo "$evm"/libalt_evm_decode-*.rlib)" \
            --extern chrono="$(echo "$deps"/libchrono-*.rlib)" "$@"
    }
    build_probe --crate-type=rlib -Cembed-bitcode=yes "$out/order.rs"
    build_probe --crate-type=cdylib -Clto=thin -Clinker=true -Csave-temps \
        --extern support="$(echo "$deps"/libsupport-*.rlib)" --extern order="$out/liborder.rlib" \
        --crate-name tip "$out/probe.rs"
done
