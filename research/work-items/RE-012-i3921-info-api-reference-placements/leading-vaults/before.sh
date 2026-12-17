set -eu
export RUSTUP_TOOLCHAIN=1.95.0
base=bff8085d9b2df0db08c50da10fa5bacf2acf27ff
tmp=$(mktemp -d work/vault-before-XXXXX)
git archive "$base" src/{node115-chain-name-codec,node115-spot-mark-codec,info-api,global-constants,node115-json-error-position,node115-json-string-scanner,node115-replica-response-json,node115-risk-candidate-scan} | tar -x -C "$tmp"
d=$PWD/$tmp/build/debug
cargo build --locked --offline --quiet --manifest-path "$tmp/src/info-api/Cargo.toml" --target-dir "$tmp/build"
rustc --edition=2021 "$(dirname "$0")/probe.rs" -L dependency="$d/deps" --extern info_api="$d/libinfo_api.rlib" -o "$tmp/probe"
"$tmp/probe"
