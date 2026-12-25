#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
batch=$here/../RE-008-node115-consensus-identity-batch-14
(cd "$batch" && sha256sum --check --quiet MANIFEST.sha256)
sysroot=$(rustc +1.95.0 --print sysroot)
commit=$(rustc +1.95.0 -vV | sed -n 's/^commit-hash: //p')
# With rust-src installed rustc names inlined std code by its local path; map it back to the /rustc/<commit> name #115 has.
remap=--remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$commit
tmp=$(mktemp -d "$PWD/work/cert-signers.XXXXXXXX")
for pass in first second; do
    (
        mkdir "$tmp/$pass"
        cd "$tmp/$pass"
        python3 -B "$here/model.py"
        flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=4 -Cllvm-args=-threads=3 "$remap")
        rustc "${flags[@]}" --target=x86_64-unknown-linux-gnu --crate-type=rlib \
            --crate-name=hardfork -o libhardfork.rlib "$batch/source/hardfork.rs"
        for mode in qc tc clone; do
            src=model.rs
            extra=()
            if [[ "$mode" == tc ]]; then extra+=(--cfg timeout); fi
            if [[ "$mode" == clone ]]; then src=cloned.rs; fi
            mkdir "$mode"
            rustc "${flags[@]}" --crate-type=cdylib --crate-name=consensus_types --emit=obj \
                -Crelocation-model=pie -Cllvm-args=-inline-threshold=150 -Adead_code \
                --extern hardfork=libhardfork.rlib "${extra[@]}" --out-dir="$mode" "$src"
        done
    )
done
python3 -B "$here/census.py" "$tmp" "$@"
