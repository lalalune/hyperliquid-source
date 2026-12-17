set -euo pipefail
q=$(dirname "$0")
s=src/node115-bridge-request-abi
c=src/node115-consensus
base=ecd82e08251aa732c51c72c6913a2babfc8b572b
echo "bash $0"
rustc -Vv
cargo -V
python3 -V
cc --version | head -1
sha256sum "$s"/Cargo.lock "$s"/src/*.rs "$c"/Cargo.lock "$c"/src/signing.rs tools/action_wire_signing_digest_115.py research/work-items/RE-005-node115-action-signing/{verify,recovery}.py research/work-items/RE-010-node115-action-public-recovery/traces.py
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
rustfmt --edition 2021 --check "$q/probe.rs"
t=$(mktemp -d work/bridge-sequence.XXXXXX)
trap 'rm -rf "$t"' EXIT
git archive "$base" "$s/src" | tar -x -C "$t"
sha256sum "$t/$s/src/tracker.rs" | cut -d' ' -f1
cargo build --offline --locked --release --manifest-path "$c/Cargo.toml" --target-dir "$t/backend" >"$t/build" 2>&1 || { tail -40 "$t/build"; exit 1; }
grep -E '^warning: `|^ +Finished' "$t/build" || true
lib="$t/backend/release"
nested=("$lib"/deps/libnode115_nested_certificate_decision-*.rlib)
for variant in before opt0 opt3; do
    src=$s
    level=3
    if [ "$variant" = before ]; then src="$t/$s"; fi
    if [ "$variant" = opt0 ]; then level=0; fi
    rustc --edition 2021 --crate-name node115_bridge_request_abi --crate-type rlib -Copt-level="$level" "$src/src/lib.rs" -o "$t/libabi.rlib"
    rustc --edition 2021 -Copt-level="$level" -L dependency="$lib/deps" --extern node115_consensus="$lib/libnode115_consensus.rlib" --extern node115_nested_certificate_decision="$nested" --extern node115_bridge_request_abi="$t/libabi.rlib" "$q/probe.rs" -o "$t/$variant"
done
python3 -Bu "$q/replay.py" "$t/before" "$t/opt0" "$t/opt3"
