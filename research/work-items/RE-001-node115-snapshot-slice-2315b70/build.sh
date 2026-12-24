set -euo pipefail
out=$1
mkdir "$out"
for mode in positive default; do
    extra=()
    if [[ $mode == positive ]]; then
        extra=(-Cllvm-args=-consthoist-min-num-to-rebase=3)
    fi
    rustc +1.95.0 --edition=2024 -Awarnings -Copt-level=3 -Coverflow-checks=yes \
        --crate-type=cdylib -Clto=thin -Ccodegen-units=2 -Csave-temps -Clinker=true \
        -Cllvm-args=-inline-threshold=445 "${extra[@]}" "$(dirname "$0")/main.rs" --out-dir "$out/$mode"
done
