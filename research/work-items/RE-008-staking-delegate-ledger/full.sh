#!/bin/bash
# SPDX-License-Identifier: MIT
# Run after build.sh. The same rlib supplies the error type and ledger method.
set -eu
out=$(realpath "work/${1:?build directory}")/full
mkdir "$out"
src=research/work-items/RE-001-i3925-vaults-error-drop
CARGO_HOME="$out/home" cargo +1.95.0 build --offline --locked --release -j4 \
    --manifest-path "$src/Cargo.toml" --target-dir "$out/deps" >"$out/build.log" 2>&1
deps=$out/deps/release/deps
{ echo '#[repr(align(16))]'; cat "$src/src/tags.rs"; } >"$out/tags.rs"
cd "$out"
python3 - <<'PY'
from pathlib import Path

# Use the licensed drop probe's error variants and allocator in the ledger crate.
lib = Path("../ledger.rs").read_text()
lib = (lib[:lib.index("use std::alloc")] +
       "#[global_allocator]\nstatic ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n" +
       Path("tags.rs").read_text() + "\n" +
       lib[lib.index("#[derive(Clone, Copy, PartialEq"):lib.index("// As in the standalone")])
lib = (lib[:lib.index("    #[repr(u16)]")] + "    pub use super::Error as UserError;\n" +
       lib[lib.index("    #[derive(Clone, Copy)]\n    #[repr(u8)]"):])
for old, tag in (("NoProfile", 149), ("NoEpoch", 155), ("Disabled", 268)):
    lib = lib.replace("UserError::" + old, "UserError::E" + str(tag))
Path("ledger.rs").write_text(lib)

# Preserve the standalone caller's method call, use the prior drop build's
# module arrangement and take the addresses of both drop functions and get.
s = Path("../caller.rs").read_text().replace("Error::Zero", "Error::E51").replace("Error::Missing", "Error::E266")
s = s[:s.index("fn require_native")] + "use super::require_native;\n" + s[s.index('#[repr(C)]'):]
s = s[:s.index('#[inline(never)]')] + '''#[unsafe(no_mangle)]
pub fn get_ptr() -> for<'a, 'b> fn(&'a Exemptions, &'b Address) -> Option<&'a ()> {
    Exemptions::get
}
''' + s[s.index('#[unsafe(no_mangle)]'):]
s = s.replace('lookup(unsafe { exempt(e.chain) }, validator)', 'unsafe { exempt(e.chain) }.get(validator)')
Path('multi.rs').write_text('''use p::Error;
#[unsafe(no_mangle)]
pub fn require_native(tag: u32, missing: Error) -> Result<(), Error> {
    if tag == 1 { Ok(()) } else { Err(missing) }
}
#[unsafe(no_mangle)]
pub fn error_drop() -> unsafe fn(*mut Error) {
    std::ptr::drop_in_place
}
#[unsafe(no_mangle)]
pub fn io_drop() -> unsafe fn(*mut std::io::Error) {
    std::ptr::drop_in_place
}
pub mod staking {
''' + s + '}\n')
PY
args=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=3
      -Ldependency="$deps" -Ccodegen-units=16)
externs=()
for dep in bytes anyhow tikv_jemallocator rmp_serde serde_json; do
    r=("$deps"/lib"$dep"-*.rlib)
    test "${#r[@]}" = 1 && test -f "${r[0]}" || exit 1
    externs+=(--extern "$dep=${r[0]}")
done
rustc "${args[@]}" --crate-type=rlib --crate-name=p "${externs[@]}" ledger.rs
for mode in lcaller ldefault; do
    flags=()
    if test "$mode" = lcaller; then flags+=(-Cllvm-args=-disable-branch-fold); fi
    rustc "${args[@]}" --crate-type=cdylib -Clto=thin -Clinker=true --crate-name=node115_error_drop \
        -Csave-temps -Crelocation-model=pie --extern p=libp.rlib "${flags[@]}" --out-dir "$mode" multi.rs
done
units=()
for file in ldefault/node115_error_drop.{p.p.*,node*}.thin-lto-after-pm.bc; do
  file=${file#ldefault/}
  cmp "ldefault/$file" "lcaller/$file"
  case $file in
    node115_error_drop.node*-cgu.2.*) tail="lcaller/${file%.thin-lto-after-pm.bc}.o";;
    *) units+=("ldefault/${file%.thin-lto-after-pm.bc}.o");;
  esac
done
test "${#units[@]}" = 14
ld -r -o combined.o "${units[@]}" "$tail"
