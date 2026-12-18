set -eu
p=$(dirname "$0")
h=research/work-items/RE-001-i3917-bridge-retain-predicates/probe
d=work/pool-full
for label in first second control sort1 sort2; do
    out=$d/$label
    mkdir -p "$out"
    target=$out/target
    set --
    if [ "$label" = sort1 ] || [ "$label" = sort2 ]; then
        set -- -Cllvm-args=-inline-threshold=500
        target=$d/first/target
        cp "$p/filter.rs" "$out/filter.rs"
    elif [ "$label" = control ]; then
        target=$d/first/target
        sed 's/retain_mut(/retain(/' "$p/filter.rs" > "$out/filter.rs"
    else
        cp "$p/filter.rs" "$out/filter.rs"
        cargo +1.95.0 build --release --offline --locked -j3 -p support \
            --manifest-path "$h/Cargo.toml" --target-dir "$target"
    fi
    deps=$target/release/deps
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-type=cdylib \
        --crate-name filter -Ccodegen-units=16 -Clto=thin -Clinker=true -Csave-temps \
        --remap-path-prefix="$out=probe" -Cllvm-args=-threads=3 "$out/filter.rs" "$@" --out-dir "$out" -L dependency="$deps" \
        --extern chrono="$(echo "$deps"/libchrono-*.rlib)" --extern support="$(echo "$deps"/libsupport-*.rlib)"
done
