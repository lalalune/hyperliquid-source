#!/bin/bash
# Build the RE-001-json-agent-1ed1180 trialselc library with its inline.txt renamed to the local crate hashes.
# From the repo root, after the three build.sh steps of that packet wrote work/NAME.
set -eu
root=work/$1
lib=$root/x86_64-unknown-linux-gnu/release/deps
args=(--edition=2021 -Csymbol-mangling-version=v0 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes
      -L dependency=$lib -L dependency=$root/release/deps)
for dep in alt_state_decode serde rmp_serde serde_json; do
    r=("$lib/lib$dep"-*.rlib)
    test "${#r[@]}" -eq 1
    args+=(--extern "$dep=${r[0]}")
done
here=$(dirname "$0")
python3 "$here/replay_names.py" research/work-items/RE-001-json-agent-1ed1180/inline.txt "$root/inline.local.txt" "$root/trialselc"
dir=$root/trialsel_local
mkdir -p "$dir"
cp "$root/trialselc/seq.rs" "$root/trialselc/main.rs" "$dir"
rustc +1.95.0 --crate-type=rlib --crate-name seq "${args[@]}" -Cdebuginfo=line-tables-only -Ccodegen-units=8 "$dir/seq.rs" -o "$dir/libseq.rlib"
rustc +1.95.0 --crate-name seq_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin -Csave-temps -Clinker=true \
    -Cllvm-args="-cgscc-inline-replay=$(realpath "$root/inline.local.txt")" \
    --extern seq="$dir/libseq.rlib" "$dir/main.rs" --out-dir "$dir"
