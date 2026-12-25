#!/bin/bash
# build.sh OUT: OUT/objects gets the optimized objects of reader.rs. Plain rustc 1.95.0 and the vendored crates, offline; no LLVM tool runs.
# Works on Linux x86-64 and, for the same target, on macOS. collect.sh stands in for the linker and keeps the objects.
set -euo pipefail
out=${1:?fresh directory}; here=$(cd "$(dirname "$0")" && pwd); root=${HL_ROOT:-$(cd "$here/../../.." && pwd)}
mkdir "$out"; out=$(cd "$out" && pwd); mkdir "$out/objects" "$out/x"
t=x86_64-unknown-linux-gnu; crate=node115_alt_trading_action_deserialize
v=$root/src/node-runtime/vendor; l=/home/ubuntu/hl/code_Mainnet/z_vendor
rustc +1.95.0 -vV
# 1. The locked dependencies of the RE-010 decoder harness. jemalloc's C library is only linked, so its build script is skipped.
#    The remapped paths are those in the node's panic Locations.
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR=$out/t
RUSTFLAGS="-Clinker=true -Awarnings --remap-path-prefix=$v/serde-1.0.229=$l/serde --remap-path-prefix=$v/serde_core-1.0.229=$l/serde_core --remap-path-prefix=$v/rmp-serde-1.3.0=$l/rmp-serde" \
cargo +1.95.0 build --quiet --locked --offline --release --target $t --bin alt-action-harness \
 --manifest-path "$root/research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml" \
 --config "target.$t.jemalloc.rustc-link-lib=[\"c\"]" --config "target.$t.jemalloc.rustc-cfg=[\"prefixed\"]"
d=$out/t/$t/release/deps; k=$out/t/release/deps
lib() { local f=("$1/lib$2-"*.rlib); [ ${#f[@]} = 1 ] && [ -f "${f[0]}" ] || { echo "$2: ${f[*]}" >&2; exit 1; }; echo "--extern $2=${f[0]}"; }
# 2. The decoder crate of the repository in a scratch copy. tagged.rs takes the place of the derive on Action, with the same variants
#    and names, and the reader of UserOutcomeAction stays a function. No library source is changed.
cp -R "$root/src/node115-alt-trading-action-deserialize/src" "$out/src"; cp "$here/tagged.rs" "$out/src/"
python3 - "$out/src" <<'P'
import pathlib, sys
d = pathlib.Path(sys.argv[1])
def sub(name, a, b):
    s = (d / name).read_text(); assert s.count(a) == 1, (name, a)
    (d / name).write_text(s.replace(a, b))
sub("lib.rs", "pub mod bytes;", "#[macro_use]\nmod tagged;\npub mod bytes;")
sub("lib.rs", "#[derive(Deserialize)]\n#[serde(tag = \"type\", rename_all = \"camelCase\")]\npub enum Action {", "tagged! {\npub enum Action {")
s = (d / "lib.rs").read_text(); end = s.index("\n}\n", s.index("tagged! {")) + 3
(d / "lib.rs").write_text(s[:end] + "}\n" + s[end:])
sub("user.rs", "pub enum UserOutcomeAction {", "#[serde(remote = \"Self\")]\npub enum UserOutcomeAction {")
with (d / "user.rs").open("a") as f:
    f.write("""
impl<'de> serde::Deserialize<'de> for UserOutcomeAction {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Self::deserialize(input)
    }
}
""")
P
cfg=(--edition=2021 --target $t "-Ldependency=$d" "-Ldependency=$k" -Copt-level=3 -Cembed-bitcode=yes
     -Coverflow-checks=on -Ccodegen-units=16 -Awarnings $(lib "$d" serde))
rustc +1.95.0 "${cfg[@]}" $(lib "$d" const_hex) $(lib "$d" alt_u256) $(lib "$d" bytes) $(lib "$d" chrono) \
 --crate-name $crate --crate-type rlib --out-dir "$out/x" "$out/src/lib.rs"
OBJECTS=$out/objects rustc +1.95.0 "${cfg[@]}" $(lib "$d" rmp_serde) $(lib "$d" tikv_jemallocator) --extern $crate="$out/x/lib$crate.rlib" "-Ldependency=$out/x" \
 --crate-name alt_action_harness -Clto=thin "-Clinker=$here/collect.sh" --out-dir "$out/x" "$here/reader.rs"
ls "$out/objects" | wc -l
rm -rf "$out/t" "$out/x" "$out/src"
