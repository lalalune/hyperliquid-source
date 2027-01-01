#!/bin/bash
# From the repo root. Use a new single directory name under work/ per build.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
packet=$(dirname "$0")
bash research/work-items/RE-001-node115-agent-map-default/build.sh "$1"
root=work/$1
lib=$root/x86_64-unknown-linux-gnu/release/deps
src=$root/probes/default/state
args=(--edition=2021 -Csymbol-mangling-version=v0 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes
      -L dependency=$lib -L dependency=$root/release/deps)
for dep in alt_state_decode serde rmp_serde; do
    r=("$lib/lib$dep"-*.rlib)
    test "${#r[@]}" -eq 1
    args+=(--extern "$dep=${r[0]}")
done
for variant in wrap direct full; do
    dir="$root/$variant"
    mkdir -p "$dir"
    sed '/^pub fn skip/,$d' "$packet/seq.rs" | sed '$d' > "$dir/base.rs"
    input=$dir/seq.rs
    if [ "$variant" = full ]; then
        input=$packet/seq.rs
    elif [ "$variant" = direct ]; then
        sed '/^#\[serde(transparent)\]/,$d' "$dir/base.rs" | sed '$d;s/SeqMap<User, Extras>/SeqMap<User, Vec<agents::ExtraAgent>>/' > "$dir/seq.rs"
    else
        cp "$dir/base.rs" "$dir/seq.rs"
    fi
    rustc +1.95.0 --crate-type=rlib --crate-name seq "${args[@]}" -Ccodegen-units=8 "$input" -o "$dir/libseq.rlib"
    sed '/^fn main()/,$d' "$src/b/src/main.rs" > "$dir/main.rs"
    if [ "$variant" = full ]; then
        echo 'fn main() { std::hint::black_box(seq::skip as fn(&[u8]) -> _); std::hint::black_box(seq::read as fn(&[u8]) -> _); }' >> "$dir/main.rs"
    else
        echo 'fn main() { std::hint::black_box(seq::read as fn(&[u8]) -> _); }' >> "$dir/main.rs"
    fi
    rustc +1.95.0 --crate-name seq_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin -Csave-temps -Clinker=true \
        --extern seq="$dir/libseq.rlib" "$dir/main.rs" --out-dir "$dir"
done
