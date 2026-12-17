set -eu
p=$(dirname "$0")
s=src/node115-digest-vote-admission
out=work/abci06/probe
mkdir -p "$out"
cargo +1.95.0 build --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir "$out" --quiet
rustc +1.95.0 --edition=2024 "$p/probe.rs" -L dependency="$out/debug/deps" \
    --extern node115_digest_vote_admission="$out/debug/libnode115_digest_vote_admission.rlib" \
    --extern node115_digest_reference_handoff="$(find "$out/debug/deps" -name 'libnode115_digest_reference_handoff-*.rlib' -print -quit)" -o "$out/measure"
"$out/measure"
