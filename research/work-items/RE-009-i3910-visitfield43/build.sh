#!/usr/bin/env bash
set -euo pipefail
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
dir="$(dirname "$0")"
scratch="${1:?supply a temporary output directory}"
src=research/work-items/RE-002-node115-elf-root-visitors/visitors.rs
mkdir -p "$scratch"
echo "26b98fe3f48eabf8cef96f1a99c64e7df9617e445f3a42e15a74e964331c4698  $src" | sha256sum -c -
groups=research/work-items/RE-002-node115-elf-root-groups/groups.rs
echo "2ad9d4f419804becd987e70853df2331c9db6d3db09c905637ebf99fb8ddb68e  $groups" | sha256sum -c -
# Retain RE-002 group iteration and trait, permit inlining for the larger anchor rows.
sed '/^fn main/,$d; /#\[cfg(not(test))\]/d; s/inline(never)/inline(always)/; s/pub fn group</fn walk</' "$groups" > "$scratch/shared.rs"
cat >> "$scratch/shared.rs" <<'RS'
#[inline(never)]
fn group<const N: usize>(out: &mut Node, parts: [&[&dyn Visit]; N]) -> Result<(), Error> {
    walk(out, parts)
}

#[inline(always)]
fn route<const N: usize>(out: &mut Node, parts: [&[&dyn Visit]; N]) -> Result<(), Error> {
    if N > 10 { walk(out, parts) } else { group(out, parts) }
}
RS
sed -n '/^#\[repr(C)\]/,/^    safe fn empty/p; /^impl<T, const ID/,/^row!(/p' "$src" |
    sed '/^row!(/d; /safe fn empty/a }
         s/-> u8/-> Result<(), Error>/g; s/group(out, \&/route(out, /' >> "$scratch/shared.rs"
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
