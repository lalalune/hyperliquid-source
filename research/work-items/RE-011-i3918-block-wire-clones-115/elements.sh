#!/usr/bin/env bash
# RE-011 #3918. Use the decoder dependency build and clone probe from build.sh.
set -euo pipefail
p=$(dirname "$(realpath "$0")")
out=$(realpath "$1")
lib=$out/deps/release/deps
dir=$out/elements
mkdir "$dir"
awk '
    prev=="#[derive(Clone)]" && /^pub (struct (Header |Signed<T>|TxEip4844Wire )|enum TransactionSigned )/ {prev=""}
    NR>1 && prev!="" {print prev}
    {prev=$0}
    END {print prev}
' "$out/clone.rs" |
sed '/let hash = self.hash.clone();/,/^        }$/c\        Self { hash: self.hash.clone(), header: self.header.clone() }
     /^fn main() {/a\    std::hint::black_box(<[Header]>::to_vec as *const ());\n    std::hint::black_box(<[Tx]>::to_vec as *const ());' > "$dir/clone.rs"
cat "$p/elements.rs" >> "$dir/clone.rs"
sysroot=$(rustc +1.95.0 --print sysroot)
hash=59807616e1fa2540724bfbac14d7976d7e4a3860
test "$(rustc +1.95.0 -Vv | sed -n 's/^commit-hash: //p')" = "$hash"
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=y -Ldependency="$lib" -A dead_code
      --extern tikv_jemallocator="$(echo "$lib"/libtikv_jemallocator-*.rlib)"
      --extern once_cell="$(echo "$lib"/libonce_cell-*.rlib)"
      --remap-path-prefix="$sysroot/lib/rustlib/src/rust=/rustc/$hash")
for units in 1 2; do
    build=$dir/u$units
    mkdir "$build"
    if [[ $units == 1 ]]; then
        opts=(-Csave-temps -Clinker=true --emit=obj,link)
    else
        opts=(--emit=obj)
    fi
    "${rust[@]}" --crate-type=bin -Ccodegen-units="$units" -Clto=thin "${opts[@]}" \
        "$dir/clone.rs" --out-dir "$build"
done
{
    cat "$dir/clone.rs"
    sed 's/^    fn buffer()/    pub(super) fn buffer()/' "$p/clone_tests.rs"
    cat "$p/element_tests.rs"
} > "$dir/check.rs"
"${rust[@]}" --test "$dir/check.rs" -o "$dir/check"
"$dir/check" --test-threads=1
