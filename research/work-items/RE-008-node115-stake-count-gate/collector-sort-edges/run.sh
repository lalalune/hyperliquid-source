set -eu
d=$(dirname "$0")
s=src/node115-stake-count-gate
w=work/collector-sort
mkdir -p "$w"
rustc -Vv
readelf --version | head -1
sha256sum "$s/lib.rs" "$s/tests/collector_sort.rs"
cat >"$w/probe.rs" <<'RS'
#[path="../../src/node115-stake-count-gate/lib.rs"]
mod gate;
fn main(){std::hint::black_box(gate::evaluate as *const ());}
RS
for pass in a b; do
    mkdir -p "$w/$pass"
    rustc --edition=2021 --crate-name probe -O -Clto=thin -Ccodegen-units=16 -Coverflow-checks=yes -Csave-temps "$w/probe.rs" -o "$w/$pass/probe"
done
python3 "$d/check.py"
for mode in '' --release; do
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" --test collector_sort $mode
done
