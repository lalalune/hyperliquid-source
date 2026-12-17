set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$s"/src/{lib,nested}.rs "$s/Cargo.lock" src/node115-nested-certificate-decision/src/{decision,verifier}.rs
readelf --version | head -1
readelf -rW artifacts/node/115/hl-node | grep -E '^00000000064e64b0 .*R_X86_64_RELATIVE +595e5c0$'
python3 -B "$q/stores.py"
bash "$q/../signed-front/check.sh" >work/i3926-signed-recheck
grep -E '^(rustc|host:|LLVM|cargo |FDE|test result|2928)|hl-node$' work/i3926-signed-recheck
for profile in debug release; do
 deps=work/i3926-signed/$profile/deps
 rustc --edition 2024 -O "$q/compare.rs" -L dependency="$deps" --extern node115_certificate_caller="$(echo "$deps"/libnode115_certificate_caller-*.rlib)" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" -o work/i3926-write
 work/i3926-write
done
for change in 's/mismatch: image(150)/mismatch: image(0)/' 's/lookup: image(75)/lookup: image(0)/'; do
 sed "$change" "$q/compare.rs" >work/i3926-wrong.rs
 rustc --edition 2024 work/i3926-wrong.rs -L dependency="$deps" --extern node115_certificate_caller="$(echo "$deps"/libnode115_certificate_caller-*.rlib)" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" -o work/i3926-wrong
 if work/i3926-wrong >work/i3926-neg 2>&1; then exit 1; fi
 grep 'failed: seed' work/i3926-neg
done
sha256sum artifacts/node/115/hl-node
