set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$s"/{src/{lib,timeout_verify,timeout_storage}.rs,tests/ring_join.rs,Cargo.lock}
python3 -B "$q/trace_join.py"
rustc -Vv
cargo -V
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
for flag in '' --release; do
 cargo test --offline --locked --manifest-path "$s/Cargo.toml" $flag --quiet
done
tmp=$(mktemp -d work/i3926-join.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
cp -r "$s/src" "$tmp/src"
deps=$s/target/debug/deps
for mutation in stride split tail; do
 case "$mutation" in
 stride) change='s/base + 104/base + 103/';;
 split) change='s/rows.len().min(slots.len() - start)/rows.len()/';;
 tail) change='s/\*out = result;/out[0] = result[0];/';;
 esac
 sed "$change" "$s/src/timeout_verify.rs" >"$tmp/src/timeout_verify.rs"
 rustc --edition 2024 --crate-name node115_certificate_caller --crate-type rlib "$tmp/src/lib.rs" -L dependency="$deps" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" --extern node115_varint_buffer_writer="$(echo "$deps"/libnode115_varint_buffer_writer-*.rlib)" -o "$tmp/libmut.rlib"
 rustc --edition 2024 --test "$s/tests/ring_join.rs" -L dependency="$deps" --extern node115_certificate_caller="$tmp/libmut.rlib" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" -o "$tmp/control"
 echo "negative control $mutation"
 if "$tmp/control" >"$tmp/result"; then exit 1; fi
 grep -A2 'assertion .*failed' "$tmp/result"
done
sha256sum artifacts/node/115/hl-node
