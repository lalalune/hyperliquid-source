set -eu
queue=research/work-items/RE-001-node115-evm-pool-queue
pool=research/work-items/RE-001-node115-evm-pool-insert
d=work/evm-pool-drift
for label in first second default reverse paired repeat wire3 wire4; do
    target=work/evm-pool-queue/$label/target
    set -- -Cllvm-args=-import-instr-limit=150
    case "$label" in
        paired) target=work/evm-pool-queue/first/target; set -- "$@" -Ccodegen-units=4 ;;
        repeat) target=work/evm-pool-queue/second/target; set -- "$@" -Ccodegen-units=4 ;;
        wire3|wire4) target=work/evm-pool-queue/first/target; set -- "$@" -Ccodegen-units="${label#wire}" ;;
        default) target=work/evm-pool-queue/first/target; set -- ;;
        reverse) target=work/evm-pool-queue/first/target ;;
    esac
    out=$d/$label
    mkdir -p "$out"
    deps=$target/release/deps
    evm=$target/evm/release/deps
    sed 's/Reverse(nonce(\&i.1))/(nonce(\&i.1), Reverse(fee(\&i.1)))/' "$queue/order.rs" > "$out/order.rs"
    if [ "$label" = reverse ]; then
        sed -i '/^use std::cmp::Reverse/d;s/Reverse(fee(\&i.1))/fee(\&i.1)/' "$out/order.rs"
    fi
    echo 'pub fn append(v: &mut Vec<Item>, item: Item) { v.push(item); }' >> "$out/order.rs"
    {
        head -4 "$pool/insert.rs"
        echo 'use order::{Item, Tx, nonce, order};'
        sed -n '/^#\[inline(never)\]/,$p' "$pool/insert.rs" | sed 's/items.sort_by_key(.*;/order(items);/'
    } > "$out/insert.rs"
    case "$label" in paired|repeat|wire3|wire4)
        cat >> "$out/order.rs" <<'RS'
pub fn queue_order(items: &mut [Item]) {
    items.sort_by_key(|i| Reverse(nonce(&i.1)));
}
pub fn chronological(items: &mut [Item]) {
    items.sort_by_key(|i| i.0);
}
RS
        cat >> "$out/insert.rs" <<'RS'
#[unsafe(no_mangle)]
pub fn other(items: &mut [Item], chronological: bool) {
    if chronological {order::chronological(items)} else {order::queue_order(items)}
}
RS
        ;;
    esac
    case "$label" in wire3|wire4)
        cat "$pool/wire.rs" >> "$out/order.rs"
        echo 'pub fn discard(bytes: &[u8]) -> Option<Vec<Tx>> { rmp_serde::from_slice(bytes).ok() }' >> "$out/order.rs"
        cat >> "$out/insert.rs" <<'RS'
#[unsafe(no_mangle)]
pub fn destroy(bytes: &[u8]) -> Option<Vec<Tx>> { order::discard(bytes) }
RS
        ;;
    esac
    build_probe() {
        rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 \
            --remap-path-prefix="$out=probe" -Cllvm-args=-threads=3 --out-dir "$out" \
            -L dependency="$deps" -L dependency="$evm" \
            --extern alt_evm_decode="$(echo "$evm"/libalt_evm_decode-*.rlib)" \
            --extern rmp_serde="$(echo "$evm"/librmp_serde-*.rlib)" --extern chrono="$(echo "$deps"/libchrono-*.rlib)" "$@"
    }
    build_probe --crate-type=rlib -Cembed-bitcode=yes "$out/order.rs" "$@"
    build_probe --crate-type=cdylib -Clto=thin -Clinker=true -Csave-temps \
        --extern support="$(echo "$deps"/libsupport-*.rlib)" --extern order="$out/liborder.rlib" \
        --crate-name tip "$out/insert.rs" "$@"
done
