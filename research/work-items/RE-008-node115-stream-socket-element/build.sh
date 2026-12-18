#!/bin/bash
# MIT. Adapt the clocked probe from RE-001-node115-consensus-error-fields.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(mktemp -d "$PWD/work/stream-socket.XXXXXXXX")
root=$PWD
echo "$out" >&2
items=research/work-items
tuple=$items/RE-012-node115-tuple-line-writers/probe
test ! -e "$out/probe"
cp -r "$items/RE-012-node115-json-line-writer/probe" "$out/probe"
cp -r src/node115-base/vendor/chrono-0.4.38 "$out/probe/chrono"
cp -r src/node-runtime/vendor "$out/probe/vendor"
cp -r "$tuple/itoa-1.0.11" "$tuple/Cargo.lock" "$tuple/Cargo.toml" "$out/probe/"
for krate in node base; do
    cp "$tuple/$krate/Cargo.toml" "$out/probe/$krate/"
done
cat "$items/RE-001-node115-liner-inputs/inputs.rs" "$items/RE-001-node115-clocked-writers/hex.rs" >>"$out/probe/base/src/records.rs"
cd "$out/probe"
sed -i -e 's/fn line(\&mut self, now: NaiveDateTime/fn line(\&mut self, now: \&NaiveDateTime/' \
       -e 's/self.line(now,/self.line(\&now,/' \
       -e 's/if let Some((parent, _)) = path.rsplit_once/if path.is_empty() { panic!("empty path: {path}"); } if let Some((parent, _)) = path.rsplit_once/' \
       -e '/pub fn write<T/i\    #[inline(always)]' \
       -e '/match serde_json::to_string(record) {/,/^    }/c\    let _ = serde_json::to_string(record).map(|mut text| liner.text(*now, \&mut text));' base/src/records.rs
sed -i 's/now: NaiveDateTime) -> bool {/now: \&NaiveDateTime) -> bool { let now=*now;/' base/src/metrics.rs
sed -i '/^fn main() {/a\    black_box(base::records::Liner::owned as *const ());\n    node::diag::retain();' hl/src/main.rs
echo 'pub mod diag;' >>node/src/lib.rs
cp "$packet/socket.rs" node/src/diag.rs
printf '[profile.release.package.node]\ncodegen-units=1\n' >>Cargo.toml
sed -i '/pub fn put<T/i #[inline(never)]' base/src/records.rs
sed -i '/^impl Serialize for net::SocketAddr\(V[46]\)\? {$/s/$/ #[inline(always)]/' vendor/serde_core-1.0.229/src/ser/impls.rs
rustc +1.95.0 -Vv
for trial in first second control; do
    if [[ $trial == control ]]; then
        sed -i '/black_box(note as/d' node/src/diag.rs
    fi
    if [[ $trial != control ]]; then
        export CARGO_TARGET_DIR="$out/build-$trial"
    fi
    export RUSTFLAGS="-C save-temps"
    cargo +1.95.0 build -j3 --release --offline --locked
    mkdir "$out/$trial"
    cp "$CARGO_TARGET_DIR"/release/deps/hl-*.node-*.o "$out/$trial/"
    cp "$CARGO_TARGET_DIR"/release/deps/hl-*.serde_core-*.o "$out/$trial/"
    test "$(ls "$out/$trial" | wc -l)" -eq 2
done
cd "$root"
python3 -B "$packet/census.py" "$out" "$@"
