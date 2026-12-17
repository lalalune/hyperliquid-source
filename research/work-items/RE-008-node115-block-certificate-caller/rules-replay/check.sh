set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$s"/{src/{rules,signed,nested,lib}.rs,tests/rules.rs,Cargo.lock}
readelf -rW artifacts/node/115/hl-node | grep -E '^000000000(64e64c0|64e86f0|64dfb50) '
python3 -B "$q/trace_rules.py"
python3 -B "$q/../../RE-008-node115-block-rules-and-tc-verify/verify.py"
bash "$q/../child-verification/check.sh" >work/i3926-child-replay
grep -E '^(rustc|host:|LLVM|cargo |FDE|test result|2928|2816|assertion)|hl-node$' work/i3926-child-replay
tmp=$(mktemp -d work/i3926-rules.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
cp -r "$s/src" "$tmp/src"
deps=work/i3926-signed/debug/deps
for mutation in cap order scratch; do
 case "$mutation" in
 cap) change='s/count > 100/count >= 100/';;
 order) change='s/round <= word/round < word/';;
 scratch) change="s/scratch\\[\\.\\.32\\].copy_from_slice(hash);/scratch[0] = hash[0];/";;
 esac
 sed "$change" "$s/src/rules.rs" >"$tmp/src/rules.rs"
 rustc --edition 2024 --crate-name node115_certificate_caller --crate-type rlib "$tmp/src/lib.rs" -L dependency="$deps" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" --extern node115_varint_buffer_writer="$(echo "$deps"/libnode115_varint_buffer_writer-*.rlib)" -o "$tmp/libmut.rlib"
 rustc --edition 2024 --test "$s/tests/rules.rs" -L dependency="$deps" --extern node115_certificate_caller="$tmp/libmut.rlib" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" -o "$tmp/control"
 echo "negative control $mutation"
 if "$tmp/control" >"$tmp/result"; then exit 1; fi
 grep -A2 'assertion .*failed' "$tmp/result"
done
sha256sum artifacts/node/115/hl-node
