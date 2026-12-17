set -euo pipefail
d=$(dirname "$0")
c=src/node115-governance-codec
b=artifacts/node/115/hl-node
sha256sum "$b"
python3 -V
rustc -V
sha256sum "$c/src/lib.rs" "$c/src/proposal.rs"
objdump --version | sed -n '1p'
python3 -B "$d/probe.py" | diff - "$d/target.log"
for profile in debug release; do
    args=()
    if [[ $profile == release ]]; then args+=(--release); fi
    echo "$profile"
    cargo test --offline --locked --manifest-path "$c/Cargo.toml" "${args[@]}"
done
