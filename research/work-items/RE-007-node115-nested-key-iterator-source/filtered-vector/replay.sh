set -eu
d=$(dirname "$0")
out=${1:-work/re007-filter-vector}
rustc -V
cargo -V
python3 -V
objdump -V | head -1
sha256sum "$d"/{Cargo.lock,Cargo.toml,candidate.rs} src/node115-oracle-nested-keys/src/lib.rs
cargo rustc --manifest-path "$d/Cargo.toml" --offline --locked --release --target-dir "$out" -- -Csave-temps -Cllvm-args=-rotation-max-header-size=0
python3 "$d/compare.py" "$out"/release/deps/filter_collect-*.filter_collect.*.rcgu.o
