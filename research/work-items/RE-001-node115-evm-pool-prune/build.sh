set -eu
p=$(dirname "$0")
for label in first second guard repeat negative; do
    out=work/evm-pool-prune/$label
    units=8
    case $label in
        first|negative) base=first ;;
        second) base=second ;;
        guard) base=first; units=1 ;;
        repeat) base=second; units=1 ;;
    esac
    queue=work/evm-pool-queue/$base
    deps=$queue/target/release/deps
    evm=$queue/target/evm/release/deps
    mkdir -p "$out"
    if [ "$label" = negative ]; then
        sed 's/> limit/>= limit/' "$p/prune.rs" > "$out/prune.rs"
    else
        cp "$p/prune.rs" "$out/"
    fi
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$units" \
        --remap-path-prefix="$out=probe" -Cllvm-args=-threads=3 --out-dir "$out" \
        -L dependency="$deps" -L dependency="$evm" \
        --crate-type=cdylib -Clto=thin -Clinker=true -Csave-temps \
        --extern support="$(echo "$deps"/libsupport-*.rlib)" --extern order="$queue/liborder.rlib" \
        --crate-name tip "$out/prune.rs"
done
