#!/bin/bash
# build.sh OUT [CASE...]: stage the cases of sources.py below OUT and compile each as its own packet does (rustc 1.95.0,
# offline). Nothing is linked or run. Then: python3 -B verify.py --objects OUT
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd); shift; cd "$here"; until [ -f research/byte-windows.json ]; do cd ..; done
cases=("$@"); [ $# -gt 0 ] || cases=(finalized-withdrawal finalized-set record-withdrawal agent statistics deposit-finish registry withdraw3)
std=--remap-path-prefix=$(rustup run 1.95.0 rustc --print sysroot)/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860
save="-Csave-temps -Clinker=true"; [ -z "${OBJOUT:-}" ] || save=   # OBJOUT: folder of a linker stand-in that keeps the objects
for case in "${cases[@]}"; do
    IFS=$'\t' read -r dir target flags < <(PYTHONPATH=$here python3 -B -c "
import sources
d, t, f = sources.stage('$case', '$out/$case')
print(d, t or 'x', ' '.join(f), sep='\t')")
    export CARGO_TARGET_DIR=$out/$case/target CARGO_INCREMENTAL=0
    args=(--release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$dir/Cargo.toml")
    case $case in
    record-withdrawal)
        cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path src/bridge/Cargo.toml
        lib=$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release
        rustc +1.95.0 --edition=2021 --crate-type=rlib --target x86_64-unknown-linux-gnu -Crelocation-model=pie -Copt-level=3 -Coverflow-checks=yes \
            -Ccodegen-units=1 --emit=obj $flags --extern bridge="$lib/libbridge.rlib" -Ldependency="$lib/deps" "$dir/probe.rs" -o "$out/$case/probe.o";;
    withdraw3) RUSTFLAGS="$flags $save" cargo +1.95.0 build "${args[@]}";;
    *) [ "$target" = x ] && target=; cargo +1.95.0 rustc "${args[@]}" $target -- "$std" $flags $save;;
    esac
done
