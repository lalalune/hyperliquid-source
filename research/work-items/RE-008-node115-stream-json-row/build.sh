#!/bin/bash
# MIT. Adapt the clocked probe from RE-001-node115-consensus-error-fields.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(mktemp -d "$PWD/work/stream-row.XXXXXXXX")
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
       -e '/pub fn put<T/i #[inline(never)]' base/src/records.rs
sed -i 's/now: NaiveDateTime) -> bool {/now: \&NaiveDateTime) -> bool { let now=*now;/' base/src/metrics.rs
sed -i '/^fn main() {/a\    black_box(base::records::Liner::owned as *const ());\n    node::diag::retain();' hl/src/main.rs
echo 'pub mod diag;' >>node/src/lib.rs
cp "$packet/stream.rs" node/src/diag.rs
# Keep the location line numbers intact.
j=vendor/serde_json-1.0.154/src/ser.rs
sed -i '410s/^    fn collect_str/    #[inline(never)] fn collect_str/' "$j"
sed -i '/^impl Serialize for net::SocketAddr\(V[46]\)\? {$/s/$/ #[inline(always)]/' vendor/serde_core-1.0.229/src/ser/impls.rs
rustc +1.95.0 -Vv
export CARGO_TARGET_DIR="$out/deps"
cargo +1.95.0 build -j4 --release --locked --offline --workspace
f="$CARGO_TARGET_DIR/release/deps"
common=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie
        -Cllvm-args=-threads=3 -Ldependency="$f")
for name in chrono tikv_jemallocator base serde; do
    files=("$f"/lib"$name"-*.rlib)
    test "${#files[@]}" = 1
    common+=(--extern "$name=${files[0]}")
done
for trial in first second short; do
    if [[ $trial == short ]]; then
        sed -i 's/32]/31]/g;s/66]/64]/g' node/src/diag.rs
    fi
    d="$out/$trial"
    mkdir "$d"
    rustc +1.95.0 --crate-name=node --crate-type=rlib -Clinker-plugin-lto -Ccodegen-units=1 \
        "${common[@]}" --out-dir="$d" node/src/lib.rs
    rustc +1.95.0 --crate-name=hl -Clto=thin --extern=node="$d/libnode.rlib" -Csave-temps \
        "${common[@]}" --out-dir="$d" hl/src/main.rs
    mkdir "$d/socket"
    ln "$d"/hl.node.*.o "$d/socket/hl-node.o"
    ln "$d"/hl.serde_core-*.o "$d/socket/hl-serde_core.o"
done
cd "$root"
python3 -B "$packet/check.py" "$out"
