#!/usr/bin/env bash
# RE-005 / issue #3912: diagnostic ThinLTO import-limit, codegen-unit-default and fat-LTO builds (README).
# Usage (repository root, after RE-005-node115-action-serialize-dispatch/build.sh BUILD_DIR):
#   sweep.sh [BUILD_DIR]        default work/re005-action-serialize/build
# Compiles the dispatcher source (main: action_serialize.rs, 16 codegen units) and the entry-context source
# (ctx: action_serialize.rs + entry_context.rs, 5 codegen units) with -Cllvm-args=-import-instr-limit=N,
# then both sources without -Ccodegen-units (cargo's default) and with -Clto=fat. Each build runs its
# comparison binary, is profiled with the dispatch packet's verify.py --profile (ten noop-path functions)
# and with ir_probe.py, and is deleted. Rewrites sweep.tsv and sweep_ir.tsv in this packet.
set -euo pipefail

p="research/work-items/RE-005-node115-serialize-entry-capture-replay"
d="research/work-items/RE-005-node115-action-serialize-dispatch"
build="${1:-work/re005-action-serialize/build}"
deps="${CARGO_TARGET_DIR:-$PWD/work/re005-action-serialize/target}/release/deps"
llvm="$(rustc +1.95.0 --print sysroot)/lib/libLLVM.so.22.1-rust-1.95.0-stable"
rustc +1.95.0 --version
mkdir -p "$build"
cat "$d/action_serialize.rs" "$d/entry_context.rs" > "$build/entry_context_crate.rs"
cmp "$build/entry_context_crate.rs" <(cat "$d/action_serialize.rs" "$d/entry_context.rs")
out="$build/sweep.tsv"
irout="$build/sweep_ir.tsv"
printf 'config\tcodegen_units\tstart_va\tfunction\ttarget_bytes\tcompiled\tmatched\n' > "$out"
printf 'config\tkind\twhere\tvalue\n' > "$irout"

one() {  # one NAME SOURCE CGUS LTO [rustc flags...]
    local name="$1" src="$2" cgus="$3" lto="$4"
    shift 4
    local file ext=(serde rmp_serde tikv_jemallocator) cg=() label=0 args=() crate
    if [ "$src" = main ]; then file="$d/action_serialize.rs"; else file="$build/entry_context_crate.rs"; ext+=(rmp); fi
    for crate in "${ext[@]}"; do
        local libs=("$deps"/lib"$crate"-*.rlib)
        test "${#libs[@]}" = 1
        args+=(--extern "$crate=${libs[0]}")
    done
    if [ "$cgus" != default ]; then cg=(-Ccodegen-units="$cgus"); label="$cgus"; fi
    local b="$build/sweep-$name"
    rm -rf "$b"
    mkdir -p "$b"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto="$lto" "${cg[@]}" \
        -Csave-temps --target x86_64-unknown-linux-gnu --crate-type bin \
        --crate-name re005_action_serialize "${args[@]}" -L "dependency=$deps" "$@" \
        --out-dir "$b" "$file"
    "$b/re005_action_serialize" > /dev/null
    PYTHONDONTWRITEBYTECODE=1 python3 "$d/verify.py" --profile "$label" "$b" | sed "s/^/$name\t/" >> "$out"
    if [ "$lto" = thin ]; then
        PYTHONDONTWRITEBYTECODE=1 python3 "$p/ir_probe.py" "$llvm" "$b" | sed "s/^/$name\t/" >> "$irout"
    fi
    rm -rf "$b"
    echo "$name profiled"
}

for n in 0 10 30 50 70 100 150 200 300 500 1000 3000; do
    one "main16-import$n" main 16 thin -Cllvm-args=-import-instr-limit="$n"
    one "ctx5-import$n" ctx 5 thin -Cllvm-args=-import-instr-limit="$n"
done
one main-default-cgus main default thin
one ctx-default-cgus ctx default thin
one main16-fat main 16 fat
one ctx5-fat ctx 5 fat
one main1-fat main 1 fat
cp "$out" "$p/sweep.tsv"
cp "$irout" "$p/sweep_ir.tsv"
echo "sweep.tsv and sweep_ir.tsv rewritten from $out and $irout"
