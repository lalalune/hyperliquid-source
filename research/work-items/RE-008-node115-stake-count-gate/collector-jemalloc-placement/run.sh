set -eu
h=research/work-items/RE-002-node115-collections-monomorph-census/harness
w=work/ks/deps
d=$(dirname "$0")
rustc -Vv
cargo -V
readelf --version | head -1
sha256sum "$h/Cargo.lock" src/node115-stake-count-gate/lib.rs
cargo build --manifest-path "$h/Cargo.toml" --release --locked --offline -p tikv-jemallocator --target-dir "$w" -j4
deps=$w/release/deps
set -- "$deps"/libtikv_jemallocator-*.rlib
test "$#" = 1
cat >"$w/probe.rs" <<'RS'
#[path="../../../src/node115-stake-count-gate/lib.rs"]
mod gate;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { std::hint::black_box(gate::evaluate as *const ()); }
RS
for pass in a b; do
    mkdir -p "$w/$pass"
    rustc --edition=2021 --crate-name probe -O -Clto=thin -Ccodegen-units=16 -Coverflow-checks=yes -Csave-temps -Ldependency="$deps" --extern tikv_jemallocator="$1" "$w/probe.rs" -o "$w/$pass/probe"
done
python3 "$d/place.py"
