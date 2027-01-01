#!/bin/bash
# Reuse the locked dependencies of a completed RE-001-agent-seq-180fd00 build.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
D=research/work-items/RE-001-agent-seq-180fd00
root=work/$1
lib=$root/x86_64-unknown-linux-gnu/release/deps
dir=$root/pending
mkdir -p "$dir"
sed 's/SeqMap<User, (Address, Time)>/SeqMap<User, std::collections::BTreeSet<(Address, Time)>>/' "$D/seq.rs" > "$dir/seq.rs"
args=(--edition=2021 -Csymbol-mangling-version=v0 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes
      -L dependency=$lib -L dependency=$root/release/deps)
for dep in alt_state_decode serde rmp_serde; do
    r=("$lib/lib$dep"-*.rlib)
    test "${#r[@]}" -eq 1
    args+=(--extern "$dep=${r[0]}")
done
rustc +1.95.0 --crate-type=rlib --crate-name seq "${args[@]}" -Ccodegen-units=8 "$dir/seq.rs" -o "$dir/libseq.rlib"
rustc +1.95.0 --crate-name seq_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin -Csave-temps -Clinker=true \
    --extern seq="$dir/libseq.rlib" "$root/full/main.rs" --out-dir "$dir"
# Replace only the Extras owner. Keep the ordered set and the same driver.
here=$(dirname "$0")
dir=$root/owned
mkdir -p "$dir"
sed '/^#\[serde(transparent)\]/,$d' "$root/pending/seq.rs" | sed '$d' >"$dir/seq.rs"
cat "$here/owner.rs" >>"$dir/seq.rs"
sed -n '/^pub fn skip/,$p' "$root/pending/seq.rs" | sed '1i#[inline(never)]' >>"$dir/seq.rs"
rustc +1.95.0 --crate-type=rlib --crate-name seq "${args[@]}" -Ccodegen-units=8 "$dir/seq.rs" -o "$dir/libseq.rlib"
rustc +1.95.0 --crate-name seq_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin -Csave-temps -Clinker=true \
    --extern seq="$dir/libseq.rlib" "$root/full/main.rs" --out-dir "$dir"
