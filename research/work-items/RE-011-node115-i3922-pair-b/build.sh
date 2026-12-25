#!/usr/bin/env bash
# Two small Rust inputs, one codegen unit. Only the post-ThinLTO ET_REL is used.
set -euo pipefail
root=$PWD
p=$root/research/work-items/RE-011-i3922
w=$root/work/i3922-pair-b
mkdir -p "$w"
export TMPDIR=$w RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
h=$p-api-error-message/harness
(
    cd "$root/research/work-items"
    sha256sum --check --quiet <<'HASHES'
612b94331dcb3d5f9bd626a550ae491a8686e0db20f6b7cbddb9d3c15be863ae  RE-011-i3922-api-error-message/harness/mybin/src/main.rs
02daca0c4cbaf7f60f927f412d3e224e176662a0afe2c546337dddb4b6cac71f  RE-011-i3922-api-error-message/harness/mylib/src/lib.rs
4ef4cdddf1de7a236232e4d713992fd5c9df25142ee10a524c0a6d7a1d9f95c4  RE-011-i3922-box-factories/probe.rs
HASHES
)
cd "$(mktemp -d "$w/build.XXXXXXXX")"
sed -n '1,/^}$/p' "$p-box-factories/probe.rs" > main.rs
sed '/^#\[global_allocator\]/,+1d' "$h/mybin/src/main.rs" >> main.rs
rust=(rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C codegen-units=1)
"${rust[@]}" --crate-name mylib --crate-type rlib "$h/mylib/src/lib.rs" -o libmylib.rlib
# Request whole-program ThinLTO but omit final linking. Allocator imports stay unresolved.
"${rust[@]}" -C lto=thin -C save-temps -C linker=/usr/bin/true --crate-name mybin main.rs --extern mylib=libmylib.rlib
set -- mybin.mybin.*.rcgu.o
test "$#" = 1 && test -s "$1" || exit 1
printf '%s\n' "$PWD/$1"
