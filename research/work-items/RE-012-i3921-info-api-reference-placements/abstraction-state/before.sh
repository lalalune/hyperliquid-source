set -eu
export RUSTUP_TOOLCHAIN=1.95.0
base=51a425909d25ad54b5d73da7a89b5a727dabd8ee
tmp=$(mktemp -d work/abstraction-before-XXXXX)
git archive "$base" src/{node115-chain-name-codec,node115-spot-mark-codec,info-api,global-constants,node115-json-error-position,node115-json-string-scanner,node115-replica-response-json,node115-risk-candidate-scan} | tar -x -C "$tmp"
d=$PWD/$tmp/build/debug
cargo build --locked --offline --quiet --manifest-path "$tmp/src/info-api/Cargo.toml" --target-dir "$tmp/build"
if rustc --edition=2021 "$(dirname "$0")/cases.rs" -L dependency="$d/deps" --extern info_api="$d/libinfo_api.rlib" --extern global_constants="$(echo "$d"/deps/libglobal_constants-*.rlib)" -o "$tmp/cases" 2>"$tmp/negative"; then exit 1; fi
grep 'error.*from_reader' "$tmp/negative"
