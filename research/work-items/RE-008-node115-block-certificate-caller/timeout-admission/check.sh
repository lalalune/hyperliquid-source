set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$s"/{src/{lib,rules,nested,timeout_storage,timeout_verify}.rs,tests/timeout_verify.rs,Cargo.lock} src/node115-nested-certificate-decision/src/{quorum,stake}.rs
readelf -rW artifacts/node/115/hl-node | grep -E '^00000000064e(64b0|8780) '
python3 -B "$q/edges.py"
bash "$q/../rules-replay/check.sh" >work/i3926-rules-repeat
grep -E '^(rustc|host:|LLVM|cargo |FDE|test result|2928|2816|assertion)|hl-node$' work/i3926-rules-repeat
tmp=$(mktemp -d work/i3926-tc.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
cp -r "$s/src" "$tmp/src"
deps=work/i3926-signed/debug/deps
for mutation in endpoint exclusive collector; do
 case "$mutation" in
 endpoint) change='s/(end, second)/(second, end)/';;
 exclusive) change='s/maximum >= round/maximum > round/';;
 collector) change='s/for row in \&rows/for row in rows.iter().rev()/';;
 esac
 sed "$change" "$s/src/timeout_verify.rs" >"$tmp/src/timeout_verify.rs"
 rustc --edition 2024 --crate-name node115_certificate_caller --crate-type rlib "$tmp/src/lib.rs" -L dependency="$deps" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" --extern node115_varint_buffer_writer="$(echo "$deps"/libnode115_varint_buffer_writer-*.rlib)" -o "$tmp/libmut.rlib"
 rustc --edition 2024 --test "$s/tests/timeout_verify.rs" -L dependency="$deps" --extern node115_certificate_caller="$tmp/libmut.rlib" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" -o "$tmp/control"
 echo "negative control $mutation"
 if "$tmp/control" >"$tmp/result"; then exit 1; fi
 grep -A2 'assertion .*failed' "$tmp/result"
done
sha256sum artifacts/node/115/hl-node
