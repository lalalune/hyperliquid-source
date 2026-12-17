set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$s"/{src/{lib,timeout_storage,timeout_verify}.rs,tests/timeout_verify.rs,Cargo.lock} src/node115-tree-next/lib.rs
python3 -B "$q/trace_tree.py"
python3 -B "$q/../timeout-tree-order/tree.py" >work/i3926-tree-static
tail -1 work/i3926-tree-static
bash "$q/../timeout-admission/check.sh" >work/i3926-tree-run
grep -E '^(rustc|host:|LLVM|cargo |test result|2928|2816|negative control|assertion)' work/i3926-tree-run
tmp=$(mktemp -d work/i3926-tree.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
rustc --edition 2021 --crate-type rlib --crate-name node115_tree_next src/node115-tree-next/lib.rs -o "$tmp/libnext.rlib"
compare() {
 rustc --edition 2024 -O "$q/compare.rs" -L dependency="$deps" --extern node115_tree_next="$tmp/libnext.rlib" --extern node115_certificate_caller="$1" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" -o "$tmp/check"
}
for profile in release debug; do
 deps=work/i3926-signed/$profile/deps
 compare "$(echo "$deps"/libnode115_certificate_caller-*.rlib)"
 echo "$profile"
 "$tmp/check"
done
cp -r "$s/src" "$tmp/src"
for mutation in left index height; do
 case "$mutation" in
 left) change='s/0x458 + 8 \* len as usize/0x458usize/';;
 index) change='s/id, 0, len as u64/id, 0, 0/';;
 height) change='s/base, head, 0/base, 0, 0/';;
 esac
 sed "$change" "$s/src/timeout_verify.rs" >"$tmp/src/timeout_verify.rs"
 rustc --edition 2024 --crate-name node115_certificate_caller --crate-type rlib "$tmp/src/lib.rs" -L dependency="$deps" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" --extern node115_varint_buffer_writer="$(echo "$deps"/libnode115_varint_buffer_writer-*.rlib)" -o "$tmp/libmut.rlib"
 compare "$tmp/libmut.rlib"
 echo "negative control $mutation"
 if "$tmp/check" >"$tmp/result" 2>&1; then exit 1; fi
 grep -A2 'assertion .*failed' "$tmp/result"
done
sha256sum artifacts/node/115/hl-node
