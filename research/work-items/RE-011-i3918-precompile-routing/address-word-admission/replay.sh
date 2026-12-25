set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
rustc -V
cargo -V
objdump --version | head -1
sha256sum "$f" src/evm/{Cargo.lock,src/{address_reads,fork_state}.rs,tests/address_admission.rs}
map=$(mktemp)
trap 'rm -f "$map"' EXIT
python3 "$q/../dispatcher-placement/check.py" >"$map"
diff -u "$q/../dispatcher-placement/offline.log" "$map"
while read -r id slot kind start end; do
    echo "$id $slot $kind $start $end"
    objdump -d -Mintel -w --start-address="$start" --stop-address="$end" "$f" |
      cut -d'<' -f1 | sed 's/ *$//' |
      grep -E '^[ ]*[0-9a-f]+:' |
      awk 'NR<=105 || /38df8ed:|38e1a42:|38e7f8b:|38e3edf:|38e2165:|38e802e:|38e4081:|38df99[0-9a-f]:/ || /7475706e69206469|2064696c61766e49|cmp +al,0xc|call +38f9750/ {last=NR+12} NR<=last'
done < <(grep -E '^(080[345]|0810) ' "$map")
args=(--offline --locked --manifest-path src/evm/Cargo.toml)
for mode in debug release; do
    echo "$mode"
    if [[ $mode == release ]]; then args+=(--release); fi
    cargo test -q "${args[@]}" --test address_admission -- --nocapture | sed 's/; finished in .*//'
    cargo test -q "${args[@]}" | sed -n '/test result:/s/; finished in .*//p'
done
