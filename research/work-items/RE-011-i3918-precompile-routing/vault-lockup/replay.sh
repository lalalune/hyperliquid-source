set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
s=src/evm/src/address_reads
d=$(mktemp -d work/lockup.XXXXXX)
trap 'rm -r "$d"' EXIT
rustc -V
cargo -V
python3 -V
objdump --version | sed -n '1p'
sha256sum "$f" src/evm/Cargo.lock "$s"/vault_{lockup,clock,user_index,duration,time}.rs src/evm/tests/vault_lockup.rs
readelf -wf "$f" | grep -E ' FDE .*pc=0+(44acdc0|16290d0|15ed960|162a9a0|45578e0)\.' | awk '{print} END{exit NR!=5}'
readelf -rW "$f" | grep -E '^0+(64e6e90 .*44acdc0|64e0f70 .*15ed960|64e0f78 .*162a9a0|64e0aa0 .*16290d0|64dfb50 .*memcmp)' | awk '{print} END{exit NR!=5}'
for pair in '38e0c10 38e0c37' '44acdc0 44ad02c' '16290d0 16292fc'; do
    objdump -dw -Mintel --start-address=0x${pair% *} --stop-address=0x${pair#* } "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
objdump -s --start-address=0x4679d0 --stop-address=0x4679dc "$f" | grep '^ 4679d0' | sed 's/ *$//'
objdump -s --start-address=0x46bcaa --stop-address=0x46bfcb "$f" | grep '^ 46' | sed 's/ *$//'
python3 "$q/vectors.py" >"$d/vectors"
sha256sum <"$d/vectors"
for m in vault_{index,rows,user_index,duration,clock,lockup}; do
    printf '#[path="../../%s/%s.rs"] mod %s;\n' "$s" "$m" "$m" >>"$d/check.rs"
done
cat "$q/probe.rs" >>"$d/check.rs"
for opt in 0 3; do
    rustc --edition=2021 -A dead_code -C opt-level=$opt "$d/check.rs" -o "$d/check"
    "$d/check" <"$d/vectors"
    if sed '1s/ 0$/ 1/' "$d/vectors" | "$d/check" >"$d/out" 2>&1; then exit 1; fi
    grep 'assertion .* failed' "$d/out"
done
for profile in dev release; do
    echo "$profile"
    cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_lockup --test vault_clock --test vault_duration --test vault_user_index --test vault_output --test vault_rows --test vault_index | sed '/^$/d;s/; finished in .*//'
done
