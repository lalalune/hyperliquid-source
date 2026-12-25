#!/usr/bin/env bash
# Builds independent caller objects only. No target image or executable needed.
set -euo pipefail
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 PYTHONDONTWRITEBYTECODE=1
packet=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
work=$(cd "$1" && pwd)
cp "$packet/types.rs" "$work/"
cp research/work-items/RE-002-node115-elf-root-groups/groups.rs "$work/"
(
    cd "$work"
    rustc +1.95.0 -vV
    sha256sum types.rs groups.rs
    flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=true -Ccodegen-units=1 --emit=obj)
    for family in amounts risk; do
        args=()
        if [[ $family == risk ]]; then args+=(--cfg hip); fi
        rustc +1.95.0 "${flags[@]}" "${args[@]}" -o "$family.o" types.rs
        rustc +1.95.0 "${flags[@]}" "${args[@]}" --crate-type=lib -o "$family-lib.o" types.rs
        sha256sum "$family.o" "$family-lib.o"
    done
)
python3 -B "$packet/object.py" "$work"
