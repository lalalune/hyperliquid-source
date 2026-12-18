#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work folder}
[[ $out =~ ^work/[a-zA-Z0-9_-]+$ && ! -e $out ]]
mkdir "$out"
cp -R research/work-items/RE-010-i3912-action-serializers-rmp0814/harness "$out/"
cp -R src/node-runtime/vendor/rmp-serde-1.3.0 "$out/rmp-serde"
sed -i -e 's|../../../../src/|../../../src/|g' -e 's|../../RE-012-|../../../research/work-items/RE-012-|' \
    -e 's|../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmp-serde|' "$out/harness/Cargo.toml"
# Keep the three enum opening methods separate, as in this specialization.
sed -i -e '692i\    #[inline(never)]' -e '725i\    #[inline(never)]' -e '751i\    #[inline(never)]' "$out/rmp-serde/src/encode.rs"
if [[ ${2:-} != control ]]; then
    f="$out/harness/src/bin/named.rs"
    sed -i '/^fn main() {/a\    black_box(words as fn(\&mut _, _));' "$f"
    cat >>"$f" <<'EOF'
fn words(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}
EOF
fi
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=5
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" --bin named -- -Ccodegen-units=9
