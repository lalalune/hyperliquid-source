set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$s"/{src/{lib,timeout_verify,timeout_lane}.rs,tests/reclaimed_fold.rs,Cargo.lock} "$q/../../RE-008-node115-nested-certificate-decision/gen_digest_corpus.py"
python3 -B "$q/trace_outer.py"
python3 -B "$q/../reclaimed-fold/vectors.py" >work/i3926-seven
cat work/i3926-seven
while read -r addr raw hash; do
 grep -q "$addr" "$s/tests/reclaimed_fold.rs"
 grep -q "$hash" "$s/tests/reclaimed_fold.rs"
done <work/i3926-seven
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
for mutation in priority migration cancellation; do
 cp "$s/src/timeout_lane.rs" "$tmp/src/"
 cp "$s/src/timeout_verify.rs" "$tmp/src/"
 case "$mutation" in
 priority) sed -i 's/spans.reverse();/spans.rotate_left(0);/' "$tmp/src/timeout_verify.rs";;
 migration) sed -i 's/^                false,$/                true,/' "$tmp/src/timeout_lane.rs";;
 cancellation) sed -i '/[*]out = result;/{n;s/return;/continue;/;}' "$tmp/src/timeout_verify.rs";;
 esac
 rustc --edition 2024 --crate-name node115_certificate_caller --crate-type rlib "$tmp/src/lib.rs" -L dependency="$deps" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" --extern node115_varint_buffer_writer="$(echo "$deps"/libnode115_varint_buffer_writer-*.rlib)" -o "$tmp/libmut.rlib"
 rustc --edition 2024 --test "$s/tests/reclaimed_fold.rs" -L dependency="$deps" --extern node115_certificate_caller="$tmp/libmut.rlib" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" -o "$tmp/control"
 echo "negative control $mutation"
 if "$tmp/control" stolen_outer_ring >"$tmp/result"; then exit 1; fi
 grep -A2 'assertion .*failed' "$tmp/result"
done
sha256sum artifacts/node/115/hl-node
