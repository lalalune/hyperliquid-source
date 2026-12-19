set -eu
p=$(dirname "$0")
for name in first second inline ascending outer repeat; do
    q=work/evm-pool-queue/first
    if [ "$name" = second ] || [ "$name" = repeat ]; then q=work/evm-pool-queue/second; fi
    deps=$q/target/release/deps
    evm=$q/target/evm/release/deps
    out=work/evm-pool-trim-order/$name
    mkdir -p "$out"
    case "$name" in
        outer|repeat) sed 's/(Reverse(r.1), tip(\&r.0, base))/Reverse((r.1, Reverse(tip(\&r.0, base))))/' "$p/sort.rs" ;;
        inline) sed 's/^pub fn tip/#[inline] fn tip/' "$p/sort.rs" ;;
        ascending) sed 's/Reverse(r.1)/r.1/;/^use std::cmp::Reverse/d' "$p/sort.rs" ;;
        *) cat "$p/sort.rs" ;;
    esac >"$out/sort.rs"
    echo '#[unsafe(no_mangle)] pub fn run(rows: &mut [sort::Row], base:u64) {sort::trim(rows,base)}' >"$out/probe.rs"
    probe_compiler() {
        rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 \
            --remap-path-prefix="$out=probe" -Cllvm-args=-threads=2 --out-dir "$out" \
            -L dependency="$q" -L dependency="$deps" -L dependency="$evm" --extern order="$q/liborder.rlib" \
            --extern chrono="$(echo "$deps"/libchrono-*.rlib)" "$@"
    }
    probe_compiler --crate-type=rlib -Cembed-bitcode=yes "$out/sort.rs"
    probe_compiler --crate-type=cdylib -Clto=thin -Clinker=true -Csave-temps \
        --extern sort="$out/libsort.rlib" --crate-name tip "$out/probe.rs"
done
