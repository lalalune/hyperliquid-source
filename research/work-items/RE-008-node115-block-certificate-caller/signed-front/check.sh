set -eu
q=$(dirname "$0")
c=src/node115-certificate-caller
mkdir -p work
rustc -Vv
cargo -V
sha256sum "$c"/src/{lib,signed}.rs "$c/Cargo.lock" tools/consensus_signer_front_115.py src/node115-nested-certificate-decision/src/stake.rs
python3 -B "$q/static.py"
python3 -B "$q/oracle.py"
sha256sum work/i3926-front.txt
export CARGO_TARGET_DIR="$PWD/work/i3926-signed"
for profile in debug release; do
 flags=()
 if [ "$profile" = release ]; then flags=(--release); fi
 cargo test --quiet --offline --locked --manifest-path "$c/Cargo.toml" "${flags[@]}"
 deps="$CARGO_TARGET_DIR/$profile/deps"
 args=()
 for name in node115_certificate_caller node115_nested_certificate_decision node115_stake_predicate; do
   files=("$deps"/lib"$name"-*.rlib)
   test "${#files[@]}" = 1
   args+=(--extern "$name=${files[0]}")
 done
 rustc --edition 2024 -O "$q/compare.rs" -L dependency="$deps" "${args[@]}" -o work/i3926-front
 work/i3926-front <work/i3926-front.txt
done
sha256sum artifacts/node/115/hl-node
