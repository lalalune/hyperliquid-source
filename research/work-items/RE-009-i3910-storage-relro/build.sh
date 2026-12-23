set -euo pipefail
out=${1:?fresh directory under work/}
bash research/work-items/RE-009-i3910-storage-literals/build.sh "$out"
python3 -B research/work-items/RE-009-i3910-storage-relro/relro.py --build-remap "$out"
y=research/work-items/RE-009-node115-rocksdb-checkpoint-properties
CARGO_TARGET_DIR="$out/props" RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked --manifest-path "$y/Cargo.toml" --config "profile.release.package.node115-rocksdb-checkpoint.codegen-units=16"
