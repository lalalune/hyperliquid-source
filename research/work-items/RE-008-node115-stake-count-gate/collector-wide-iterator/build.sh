set -eu
w=work/wide115
s=src/node115-stake-count-gate/collector_keys.rs
mkdir -p "$w"
rustc -Vv
readelf --version | head -1
sha256sum "$s"
for opt in 0 3; do
    rustc --edition=2021 --test -Copt-level=$opt -Coverflow-checks=yes "$s" -o "$w/test"
    "$w/test"
done
cat >"$w/main.rs" <<'RS'
#[path="../../src/node115-stake-count-gate/collector_keys.rs"]
mod projection;
fn main() { std::hint::black_box((projection::advance(), projection::collect_keys as *const ())); }
RS
for pass in a b; do
    mkdir -p "$w/$pass"
    rustc --edition=2021 --crate-name keys -O -Clto=thin -Ccodegen-units=1 -Csave-temps -Coverflow-checks=yes -Cllvm-args=-rotation-max-header-size=3 -Cllvm-args=-inline-threshold=30 "$w/main.rs" -o "$w/$pass/keys"
done
