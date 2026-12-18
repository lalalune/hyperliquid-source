#!/bin/bash
# Compile only. Use a new, empty scratch directory under work/.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
base=research/work-items/RE-012-node115-json-line-writer
inputs=$(realpath research/work-items/RE-001-node115-liner-inputs/inputs.rs)
out=$(realpath "${1:?scratch directory}")
test ! -e "$out/probe"
(cd "$base" && sha256sum -c MANIFEST.sha256) >&2
cp -r "$base/probe" "$out/probe"
cp -r src/node115-base/vendor/chrono-0.4.38 "$out/probe/chrono"
cp -r src/node-runtime/vendor "$out/probe/vendor"
cd "$out/probe"
sed -i -e 's/fn line(\&mut self, now: NaiveDateTime/fn line(\&mut self, now: \&NaiveDateTime/' \
       -e 's/self.line(now,/self.line(\&now,/' \
       -e 's/if let Some((parent, _)) = path.rsplit_once/if path.is_empty() { panic!("empty path: {path}"); } if let Some((parent, _)) = path.rsplit_once/' base/src/records.rs
sed -i 's/now: NaiveDateTime) -> bool {/now: \&NaiveDateTime) -> bool { let now=*now;/' base/src/metrics.rs
cat "$inputs" "$packet/hex.rs" >>base/src/records.rs
sed -i '/^fn main() {/a\    black_box(base::records::Liner::owned as *const ());\n    node::diag::retain();' hl/src/main.rs
echo 'pub mod diag;' >>node/src/lib.rs
cp "$packet/diag.rs" node/src/
sed -i -e '/pub fn write<T/i\    #[inline(always)]' \
       -e 's/Ok(mut text) => liner.text(\*now, \&mut text)/Ok(text) => liner.owned(*now,text)/' base/src/records.rs
printf '[profile.release.package.node]\ncodegen-units=12\n' >>Cargo.toml
compile() {
    RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build -j3 --release --offline --locked >&2
}
compile
mkdir "$out/body"
cp "$out"/target/release/deps/hl-*.node-*.o "$out/body/"
# A unit return cannot supply the twelve bytes of time to the caller.
sed -i 's/record:\&\$ty)->NaiveDateTime/record:\&$ty)/; /^            now$/d' node/src/diag.rs
compile
