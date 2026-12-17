set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$s"/{src/{lib,timeout_verify,timeout_lane}.rs,tests/reclaimed_fold.rs,Cargo.lock} "$q/../../RE-008-node115-nested-certificate-decision/gen_digest_corpus.py"
python3 -B "$q/trace_child.py"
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
for mutation in refresh exhausted order; do
 case "$mutation" in
 refresh) change='s/if migrated { workers } else { 0 }/0/';;
 exhausted) change='s/budget == 0 && !migrated/budget == 0/';;
 order) change='s/job, direct/direct, job/';;
 esac
 sed "$change" "$s/src/timeout_lane.rs" >"$tmp/src/timeout_lane.rs"
 rustc --edition 2024 --crate-name node115_certificate_caller --crate-type rlib "$tmp/src/lib.rs" -L dependency="$deps" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" --extern node115_varint_buffer_writer="$(echo "$deps"/libnode115_varint_buffer_writer-*.rlib)" -o "$tmp/libmut.rlib"
 rustc --edition 2024 --test "$s/tests/reclaimed_fold.rs" -L dependency="$deps" --extern node115_certificate_caller="$tmp/libmut.rlib" --extern node115_nested_certificate_decision="$(echo "$deps"/libnode115_nested_certificate_decision-*.rlib)" -o "$tmp/control"
 echo "negative control $mutation"
 if "$tmp/control" >"$tmp/result"; then exit 1; fi
 grep -A2 'assertion .*failed' "$tmp/result"
done
sha256sum artifacts/node/115/hl-node
