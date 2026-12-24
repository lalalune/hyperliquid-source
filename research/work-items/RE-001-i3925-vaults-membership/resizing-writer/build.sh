set -eu
s=src/node115-vault-weight-update
q=research/work-items/RE-001-i3925-vaults-membership/resizing-writer
export CARGO_TARGET_DIR=$PWD/work/vrbuild
cargo build -q --locked --offline --manifest-path "$s/Cargo.toml" "${@:2}"
rustc --edition=2021 "$q/probe.rs" --extern node115_vault_weight_update="$CARGO_TARGET_DIR/$1/libnode115_vault_weight_update.rlib" -o work/vwriter
rustc --cfg baseline --edition=2021 "$q/probe.rs" --extern node115_vault_weight_update="$CARGO_TARGET_DIR/$1/libnode115_vault_weight_update.rlib" -o work/vold
