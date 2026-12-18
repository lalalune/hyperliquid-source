set -eu
p=$(dirname "$0")
h=research/work-items/RE-001-i3917-bridge-retain-predicates/probe
alt=research/work-items/RE-011-alt-evm-decoders/harness
d=work/pool-insert
for label in first second control order; do
    out=$d/$label
    mkdir -p "$out"
    target=$out/target
    if [ "$label" = order ]; then
        target=$d/first/target
        sed '/use std::cmp::Reverse/d;s/Reverse(fee(\&i.1))/fee(\&i.1)/' "$p/insert.rs" > "$out/insert.rs"
    elif [ "$label" = control ]; then
        target=$d/first/target
        sed 's/pool.count >= 10000/pool.count > 10000/;s/items.len() > 8/items.len() > 9/' "$p/insert.rs" > "$out/insert.rs"
    else
        cp "$p/insert.rs" "$out/insert.rs"
        cargo +1.95.0 build --release --offline --locked -j3 -p support \
            --manifest-path "$h/Cargo.toml" --target-dir "$target"
        cargo +1.95.0 build --release --offline --locked -j3 -p alt_evm_decode --features bytes-seq \
            --manifest-path "$alt/Cargo.toml" --target-dir "$target/evm"
    fi
    evm=$target/evm/release/deps
    deps=$target/release/deps
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-type=rlib \
        --crate-name filter -Ccodegen-units=16 --remap-path-prefix="$out=probe" \
        -Cllvm-args=-threads=3 "$out/insert.rs" --out-dir "$out" -L dependency="$deps" \
        -L dependency="$evm" --extern alt_evm_decode="$(echo "$evm"/libalt_evm_decode-*.rlib)" \
        --extern chrono="$(echo "$deps"/libchrono-*.rlib)" --extern support="$(echo "$deps"/libsupport-*.rlib)"
    (cd "$out" && ar x libfilter.rlib)
done
for label in first second; do
    target=$d/$label/target
    deps=$target/release/deps
    evm=$target/evm/release/deps
    out=$d/wire-$label
    mkdir -p "$out"
    cat "$p/insert.rs" "$p/wire.rs" > "$out/probe.rs"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-type=cdylib \
        --crate-name filter -Ccodegen-units=16 -Clto=thin -Clinker=true -Csave-temps \
        --remap-path-prefix="$out=probe" -Cllvm-args=-threads=3 "$out/probe.rs" --out-dir "$out" \
        -L dependency="$deps" -L dependency="$evm" --extern alt_evm_decode="$(echo "$evm"/libalt_evm_decode-*.rlib)" \
        --extern chrono="$(echo "$deps"/libchrono-*.rlib)" --extern support="$(echo "$deps"/libsupport-*.rlib)"
done
