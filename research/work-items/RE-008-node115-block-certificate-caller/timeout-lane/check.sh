set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$s"/{src/{lib,timeout_verify,timeout_lane}.rs,tests/timeout_lane.rs,Cargo.lock} src/node115-nested-certificate-decision/src/{digest,keccak,recover}.rs "$q/../../RE-008-node115-nested-certificate-decision/gen_digest_corpus.py"
readelf -rW artifacts/node/115/hl-node | grep -E '^00000000064e(64b8|0ad8) '
python3 -B "$q/trace_lane.py"
python3 -B "$q/vectors.py" >work/i3926-vectors
cat work/i3926-vectors
while read -r addr raw hash; do
 grep -q "$addr" "$s/tests/timeout_lane.rs"
 grep -q "$hash" "$s/tests/timeout_lane.rs"
done <work/i3926-vectors
bash "$q/../tree-admission/check.sh" >work/i3926-lane-run
grep -E '^(rustc|host:|LLVM|cargo |test result|2928|2816|36/36|negative control|assertion)' work/i3926-lane-run
tmp=$(mktemp -d work/i3926-lane.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
cp -r "$s/src" "$tmp/src"
deps=work/i3926-signed/debug/deps
for mutation in tag rounds error; do
 case "$mutation" in
 tag) change='s/preimage.push(2)/preimage.push(1)/';;
 rounds) change='s/round, row.value/row.value, round/';;
 error) change='s/\*out = scratch;/out[0] = scratch[0];/';;
 esac
 sed "$change" "$s/src/timeout_lane.rs" >"$tmp/src/timeout_lane.rs"
 rustc --edition 2024 --crate-name node115_certificate_caller --crate-type rlib "$tmp/src/lib.rs" -L dependency="$deps" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" --extern node115_varint_buffer_writer="$(echo "$deps"/libnode115_varint_buffer_writer-*.rlib)" -o "$tmp/libmut.rlib"
 rustc --edition 2024 --test "$s/tests/timeout_lane.rs" -L dependency="$deps" --extern node115_certificate_caller="$tmp/libmut.rlib" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" -o "$tmp/control"
 echo "negative control $mutation"
 if "$tmp/control" >"$tmp/result"; then exit 1; fi
 grep -A2 'assertion .*failed' "$tmp/result"
done
sha256sum artifacts/node/115/hl-node
