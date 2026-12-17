set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$s"/src/{retained,owners,replay,signed}.rs "$s/tests/admission.rs" "$s/Cargo.lock"
python3 -B "$q/edges.py"
bash "$q/../signed-front/check.sh" >work/i3926-descriptor
grep -E '^(rustc|host:|LLVM|cargo |FDE|test result|2928)|hl-node$' work/i3926-descriptor
tmp=$(mktemp -d work/i3926-mut.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
cp -r "$s/src" "$tmp/src"
deps=work/i3926-signed/debug/deps
for mutation in state scratch; do
 cp "$s/src/retained.rs" "$tmp/src/"
 case "$mutation" in
 state) sed -i 's/let state = word(self.descriptor, 8)/let state = word(self.descriptor, 0)/' "$tmp/src/retained.rs";;
 scratch) sed -i 's/shared.set(record);/shared.set(child);/' "$tmp/src/retained.rs";;
 esac
 rustc --edition 2024 --crate-name node115_certificate_caller --crate-type rlib "$tmp/src/lib.rs" -L dependency="$deps" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" --extern node115_varint_buffer_writer="$(echo "$deps"/libnode115_varint_buffer_writer-*.rlib)" -o "$tmp/libmut.rlib"
 rustc --edition 2024 --test "$s/tests/admission.rs" -L dependency="$deps" --extern node115_certificate_caller="$tmp/libmut.rlib" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" -o "$tmp/control"
 echo "negative control $mutation"
 if "$tmp/control" >"$tmp/result"; then exit 1; fi
 grep -A2 'assertion .*failed' "$tmp/result"
done
sha256sum artifacts/node/115/hl-node
