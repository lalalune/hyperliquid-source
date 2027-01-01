#!/bin/bash
# After RE-001-agent-pending-3029af0/build.sh with the same label.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
root=work/$1
lib=$root/x86_64-unknown-linux-gnu/release/deps
dir=$root/localtime
mkdir -p "$dir"
sed 's/Address, Time, User/Address, InnerTime, User/' "$root/owned/seq.rs" > "$dir/seq.rs"
cat >> "$dir/seq.rs" <<'RS'

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Time(InnerTime);
RS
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

# Independent insertion specialization. Keep the upstream pair type.
src=$(dirname "$0")
dir=$root/remember
mkdir -p "$dir"
sed '/^fn main()/,$d' "$root/full/main.rs" >"$dir/main.rs"
echo 'fn main() { std::hint::black_box(key::remember as fn(&mut _, _) -> _); }' >>"$dir/main.rs"
args+=(-Cllvm-args=-inline-threshold=325)
rustc +1.95.0 --crate-name key --crate-type=rlib "${args[@]}" -Ccodegen-units=8 "$src/key.rs" -o "$dir/libkey.rlib"
rustc +1.95.0 --crate-name key_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin -Csave-temps -Clinker=true \
    --extern key="$dir/libkey.rlib" "$dir/main.rs" --out-dir "$dir"
