set -euo pipefail
p=$(dirname "$0")
out=${REDUCE_BUILD:-"$PWD/work/abci-reducer"}
mkdir -p "$out"
out=$(realpath "$out")
rustc +1.95.0 -vV
python3 -c 'import capstone,elftools,sys; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
export CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
export RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0'
for h in RE-010-node115-l1-shared-hash-byte-matches/harness RE-002-node115-thinlto-std-vendor-census/sv1 RE-002-node115-vendor-census/build1; do
  name=${h##*/}
  pkgs=(-p blake3)
  if test "$name" = harness; then
    name=deps
    pkgs+=(-p tikv-jemallocator)
  fi
  (cd "research/work-items/$h" && cargo +1.95.0 build --locked --offline --release -j3 "${pkgs[@]}" --target-dir "$out/$name")
done
python3 -B "$p/check.py" "$out" "$@"
