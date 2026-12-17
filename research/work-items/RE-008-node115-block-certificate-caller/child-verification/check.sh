set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$s"/src/{nested,retained,signed,replay}.rs "$s/tests/admission.rs" "$s/Cargo.lock" src/node115-nested-certificate-decision/src/{decision,verifier,quorum,sigmap,stake,signer}.rs
readelf --version | head -1
readelf -rW artifacts/node/115/hl-node | grep -E '^00000000064e8780 .*R_X86_64_RELATIVE +595bc40$'
python3 -B "$q/edges.py"
bash "$q/../nested-writes/check.sh" >work/i3926-nested-recheck
grep -E '^(rustc|host:|LLVM|cargo |FDE|test result|2928|2816|assertion)|hl-node$' work/i3926-nested-recheck
tmp=$(mktemp -d work/i3926-child.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
cp -r "$s/src" "$tmp/src"
deps=work/i3926-signed/debug/deps
for mutation in fraction stake; do
 case "$mutation" in
 fraction) sed 's/word(\&context, 0x88)/word(\&context, 0x80)/' "$s/src/nested.rs" >"$tmp/src/nested.rs";;
 stake) sed 's/word(qc, 0x40)/word(qc, 0x38)/' "$s/src/nested.rs" >"$tmp/src/nested.rs";;
 esac
 rustc --edition 2024 --crate-name node115_certificate_caller --crate-type rlib "$tmp/src/lib.rs" -L dependency="$deps" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" --extern node115_varint_buffer_writer="$(echo "$deps"/libnode115_varint_buffer_writer-*.rlib)" -o "$tmp/libmut.rlib"
 rustc --edition 2024 --test "$s/tests/admission.rs" -L dependency="$deps" --extern node115_certificate_caller="$tmp/libmut.rlib" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" -o "$tmp/control"
 echo "negative control $mutation"
 if "$tmp/control" nested:: >"$tmp/result"; then exit 1; fi
 grep -A2 'assertion .*failed' "$tmp/result"
done
sha256sum artifacts/node/115/hl-node
