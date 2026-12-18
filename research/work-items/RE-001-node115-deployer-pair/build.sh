set -eu
label=$1
batch=$2
dst=work/deployer/$label/harness
mkdir -p "work/deployer/$label"
test ! -e "$dst"
cp -R research/work-items/RE-007-node115-dex-registry-identity-batch-$batch/harness "$dst"
grep -Fx 'pub struct Hip3Deployer(pub Address);' "$dst/l/src/dex.rs"
sed -i 's/struct Hip3Deployer(pub Address);/struct Hip3Deployer(pub User);/' "$dst/l/src/dex.rs"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
if [ "$batch" = 9 ]; then export RUSTFLAGS="$RUSTFLAGS -C llvm-args=-import-instr-limit=70"; fi
export CARGO_TARGET_DIR="$PWD/work/deployer/$label/target"
cd "$dst"
cargo +1.95.0 build --release --offline --locked -j4
