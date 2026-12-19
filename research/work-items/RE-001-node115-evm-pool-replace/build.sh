set -eu
p=$(dirname "$0")
for label in first second direct negative; do
    out=work/evm-pool-replace/$label
    mkdir -p "$out"
    base=first
    if [ "$label" = second ]; then base=second; fi
    queue=work/evm-pool-queue/$base
    deps=$queue/target/release/deps
    evm=$queue/target/evm/release/deps
    case "$label" in
        direct) sed 's/increase(pool.count, batch.0.len())/pool.count.saturating_add(batch.0.len())/' "$p/replace.rs" ;;
        negative) sed 's/pool.count.saturating_sub(old.len())/pool.count.saturating_add(old.len())/' "$p/replace.rs" ;;
        *) cat "$p/replace.rs" ;;
    esac > "$out/replace.rs"
    cat research/work-items/RE-001-node115-evm-pool-insert/wire.rs >> "$out/replace.rs"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 \
        --remap-path-prefix="$out=probe" -Cllvm-args=-threads=2 --out-dir "$out" \
        -L dependency="$deps" -L dependency="$evm" \
        --crate-type=cdylib -Clto=thin -Clinker=true -Csave-temps \
        --extern alt_evm_decode="$(echo "$evm"/libalt_evm_decode-*.rlib)" \
        --extern support="$(echo "$deps"/libsupport-*.rlib)" --extern order="$queue/liborder.rlib" \
        --crate-name tip "$out/replace.rs"
done

# Reuse the compile-only allocator with an explicit realloc implementation.
for base in first second; do
    queue=work/evm-pool-queue/$base
    out=work/evm-pool-replace/grow-$base
    mkdir -p "$out"
    deps=$queue/target/release/deps
    evm=$queue/target/evm/release/deps
    sed '/^#\[unsafe(no_mangle)\]/,$d' research/work-items/RE-001-node115-l1map-payload-inserts/driver.rs > "$out/grow.rs"
    cat "$p/grow.rs" >> "$out/grow.rs"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 \
        --remap-path-prefix="$out=probe" -Cllvm-args=-threads=2 --out-dir "$out" \
        -L dependency="$deps" -L dependency="$evm" \
        --crate-type=cdylib -Clto=thin -Clinker=true -Csave-temps \
        --extern chrono="$(echo "$deps"/libchrono-*.rlib)" --extern order="$queue/liborder.rlib" \
        --crate-name tip "$out/grow.rs"
done
