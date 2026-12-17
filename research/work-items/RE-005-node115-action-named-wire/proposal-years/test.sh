set -euo pipefail
d=$(dirname "$0")
c=src/node115-governance-codec
b=artifacts/node/115/hl-node
sha256sum "$b"
python3 -V
rustc -V
objdump --version | sed -n '1p'
python3 "$d/years.py" | diff - "$d/target.log"
for profile in debug release; do
    args=()
    if [[ $profile == release ]]; then args+=(--release); fi
    echo "$profile"
    cargo test --offline --locked --manifest-path "$c/Cargo.toml" "${args[@]}"
done
asm=$(mktemp)
trap 'rm -f "$asm"' EXIT
rustc --crate-type lib --emit=asm -O "$d/descriptor.rs" -o "$asm"
grep -F '_RNvXs9_NtNtNtCsgEmfK2I1SDS_4core3fmt3num3implNtB9_7Display3fmt' "$asm"
grep -F '"\303 \000 i\005\000"' "$asm"
