set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
s=src/evm/src/address_reads
t=$(mktemp -d work/margin.XXXXXX)
trap 'rm -r "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
rustc -V; cargo -V; objdump --version | sed -n '1p'
sha256sum src/evm/Cargo.lock "$s/margin_rows.rs" src/evm/tests/margin_rows.rs src/node115-risk-available-margin/src/{lib,am}.rs src/clearinghouse/src/{position_summary,margin_user_state,margin_resolver,margin_tiers}.rs
readelf -wf "$f" | grep -E ' FDE .*pc=0+(38e2e10|44a9430|3beb980|448b800)\.' | awk '{print} END{exit NR!=4}'
readelf -rW "$f" | grep -E '^0+(64e6d20 .*3beb980|64e95d8 .*448b800|64e4ea8 .*4524e40|64df830 .*1680c10|64df620 .*1680cbf)' | awk '{print} END{exit NR!=5}'
objdump -s --start-address=0x7cf4cc --stop-address=0x7cf4e0 "$f" | grep '^ 7cf4' | sed 's/ *$//'
for range in 38e3167:38e318a 44a9480:44a94a8 3beb980:3bebd62 448b800:448b967; do
 objdump -dw -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
for opt in 0 3; do
 echo "opt=$opt"
 args=(--edition=2021 -C opt-level="$opt")
 rustc "${args[@]}" --crate-type rlib --crate-name risk src/node115-risk-available-margin/src/lib.rs -o "$t/librisk.rlib"
 rustc "${args[@]}" --crate-type rlib "$s/margin_rows.rs" -o "$t/libmargin_rows.rlib"
 rustc "${args[@]}" -L "$t" --extern risk --extern margin_rows "$q/compare.rs" -o "$t/check"
 "$t/check" 2>"$t/diag" || { tail "$t/diag"; exit 1; }
 grep -c '^margin saturation' "$t/diag"
 sed 's/oracle\[32\.\.40\]/oracle[24..32]/' "$s/margin_rows.rs" >"$t/margin_rows.rs"
 rustc "${args[@]}" --crate-type rlib "$t/margin_rows.rs" -o "$t/libmargin_rows.rlib"
 rustc "${args[@]}" -L "$t" --extern risk --extern margin_rows "$q/compare.rs" -o "$t/mut"
 if "$t/mut" >"$t/mut.log" 2>&1; then exit 1; fi
 grep -E 'invalid position notional|assertion .* failed' "$t/mut.log"
done
for profile in dev release; do
 echo "$profile"
 cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test margin_rows --test margin_summary | sed '/^$/d;s/; finished in .*//'
done
