#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
batch="$here/../RE-008-node115-consensus-identity-batch-14"
(cd "$batch" && sha256sum --check --quiet MANIFEST.sha256)
tmp=$(mktemp -d "$PWD/work/map-equality.XXXXXXXX")
for pass in first second; do
    (
        cd "$tmp"
        mkdir "$pass"
        cd "$pass"
        cp "$batch/source/hardfork.rs" .
        # Remove the forced 0x513b200 call boundary only at the iterator dispatch.
        sed 's/Entries::Large(entries) => next_large(entries)/Entries::Large(entries) => entries.next()/' \
            "$batch/source/consensus_types.rs" > entries.rs
        flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=3)
        rustc "${flags[@]}" --target=x86_64-unknown-linux-gnu -Ccodegen-units=4 --crate-type=rlib \
            --crate-name=hardfork -o libhardfork.rlib hardfork.rs
        for mode in direct outlined two; do
            units=4
            src=entries.rs
            if [[ "$mode" == outlined ]]; then src="$batch/source/consensus_types.rs"; fi
            if [[ "$mode" == two ]]; then units=2; fi
            mkdir "$mode"
            rustc "${flags[@]}" --crate-type=cdylib --crate-name=consensus_types --emit=obj \
                -Crelocation-model=pie -Ccodegen-units="$units" -Cllvm-args=-inline-threshold=225 \
                -Adead_code --extern hardfork=libhardfork.rlib --out-dir="$mode" "$src"
        done
    )
done
python3 -B "$here/census.py" "$tmp" "$@"
