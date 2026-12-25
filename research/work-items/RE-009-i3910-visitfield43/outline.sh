#!/usr/bin/env bash
set -euo pipefail
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
dir="$(dirname "$0")"
scratch="${1:?supply a temporary output directory}"
src=research/work-items/RE-002-node115-elf-root-visitors/visitors.rs
mkdir -p "$scratch"
echo "26b98fe3f48eabf8cef96f1a99c64e7df9617e445f3a42e15a74e964331c4698  $src" | sha256sum -c -
sed '/^row!(/,$d' "$src" > "$scratch/shared.rs"
cat "$dir/types.rs" >> "$scratch/shared.rs"
cd "$scratch"
rustc +1.95.0 -vV
sed 's/queued users last total max scale/users queued last total max scale/;s/guard start end token ratio minimum/guard token end start ratio minimum/;s/}, t n);/}, n t);/;s/gpa gpc pgp prp mdb/gpa mdb pgp prp gpc/;s/low high rate bucket active alternate/rate high low bucket active alternate/' shared.rs > shifted.rs
for i in first second shifted; do
    input=shared
    if [[ "$i" = shifted ]]; then input=shifted; fi
    rustc +1.95.0 --edition=2024 --crate-type=lib --crate-name visitors -Copt-level=3 \
        -Coverflow-checks=true -Ccodegen-units=1 --emit=obj -o "$i.o" "$input.rs"
done
cmp first.o second.o
sha256sum shared.rs shifted.rs first.o second.o shifted.o
