set -eu
here=research/work-items/RE-005-pretty-tagged-tuple-5117a00
out=${1:?fresh work directory}
source <(sed '/^out=/d; /^here=/d; /^if /,$d' "$here/build.sh")
cp -R src/node115-alt-trading-action-serialize "$out/action"
sed -i 's|path = "../|path = "../../../src/|g' "$out/action/Cargo.toml"
sed -i 's|../../../src/node115-alt-trading-action-serialize|../action|' "$out/harness/Cargo.toml"
packet=$(dirname "$0")
patch --fuzz=0 -s -d "$out" -p0 <"$packet/fields.patch"
if [[ ${2:-} == control ]]; then
    sed -i '/black_box(SerializeStructVariantAsMapValue/d' "$out/serde/src/private/ser.rs"
fi
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps --cap-lints=allow' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=5
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$out/harness/Cargo.toml" --bin indented -- -Ccodegen-units=3 -Cllvm-args=-inline-cold-callsite-threshold=121
