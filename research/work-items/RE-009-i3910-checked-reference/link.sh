#!/usr/bin/env bash
# Link both probes against the two sets of fully compiled Rust dependencies.
set -euo pipefail
p=$(dirname "$0")
work=$1
map=$2
t=x86_64-unknown-linux-gnu
wi=research/work-items
a="$wi/RE-008-alt-state-type-decoders/harness/evm"
b="$wi/RE-009-i3910-archive-bin"
l="$wi/RE-009-i3910-archive-checked"
opts=(-Copt-level=3 -Cllvm-args=-threads=1 -Clto=thin -Csave-temps -Clink-arg=-Wl,--emit-relocs
      -Coverflow-checks=yes -Csymbol-mangling-version=v0)

dependencies() {
    local profile=$1 x
    shift
    local deps="$work/$profile/$t/release/deps"
    args=(-L "dependency=$work/$profile/release/deps" -L "dependency=$deps")
    for x in "$@"; do
        local files=("$deps"/lib"$x"-*.rlib)
        [[ ${#files[@]} -eq 1 && -f ${files[0]} ]] || { echo "missing or ambiguous $x"; exit 1; }
        args+=(--extern "$x=${files[0]}")
    done
}

admission() {
    local out="$work/$1/admission"
    local cfg=()
    if [[ $1 = wide ]]; then cfg+=(--cfg wide); fi
    mkdir -p "$out/lib"
    dependencies alloy alloy_consensus alloy_primitives alloy_eips alloy_trie once_cell \
        node115_archive_block tikv_jemallocator alloy_rlp keccak_asm
    local rust=(rustc +1.95.0 --edition 2024 "${opts[@]}" -Cllvm-args=-import-instr-limit=100 "${args[@]}")
    "${rust[@]}" "${cfg[@]}" --crate-name checked --crate-type rlib -Ccodegen-units=6 \
        "$p/checked.rs" -o "$out/lib/libchecked.rlib"
    "${rust[@]}" --crate-name driver -Ccodegen-units=16 --extern "checked=$out/lib/libchecked.rlib" \
        "$p/driver.rs" -o "$out/test"
}

visitor() {
    local out="$work/$1/visitor"
    mkdir -p "$out"
    if [[ $1 = map ]]; then
        # Use the production UniqueMap diagnostic in this isolated profile.
        sed 's/f.write_str("a map")/f.write_str("a map or a sequence of tuples")/' \
            "$a/l/src/state.rs" > "$out/state.rs"
    else
        cp "$a/l/src/state.rs" "$out"
    fi
    sed 's/pub receipts: Vec<ReceiptWire>/pub receipts: Vec<Item<ReceiptWire>>/;
         s/pub tx: TransactionWire, pub receipt: Option<ReceiptWire>/pub tx: Item<TransactionWire>, pub receipt: Option<Item<ReceiptWire>>/;
         s/pub body: BlockBodyWire/pub body: BlockBody/;
         s/body: block.body }/body: block.body.into() }/' "$a/l/src/node.rs" >"$out/node.rs"
    cat "$b/item.rs" "$p/signed.rs" >>"$out/node.rs"
    if [[ $1 = wide ]]; then
        cp "$a/l/src/lib.rs" "$out/main.rs"
    else
        sed '/use_it::<HyperEvm>(b);/d; /use_it::<Vec<HyperEvm>>(b);/d;
             /use_it::<(EvmState, EvmBlock)>(b);/d; /use_it::<BuildBlockContext>(b);/d' \
            "$a/l/src/lib.rs" >"$out/main.rs"
    fi
    cat "$p/clock.rs" "$p/retain.rs" >>"$out/main.rs"
    sed 's/alt_evm_decode::exercise_all/exercise_all/;s/fn main() {/fn main() { retain();/' \
        "$a/b/src/main.rs" >>"$out/main.rs"
    dependencies archive serde rmp rmp_serde alt_evm_primitives alt_u256 once_cell
    local native=("$work/alloy/$t"/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
    [[ ${#native[@]} -eq 1 && -f ${native[0]} ]]
    rustc +1.95.0 --edition 2021 "${opts[@]}" --crate-name alt_evm_decode -Ccodegen-units=16 \
        "${args[@]}" "$map" --remap-path-prefix="$out=archive" \
        -L "native=$(dirname "${native[0]}")" -l static=jemalloc_pic "$out/main.rs" -o "$out/test"
}

synthetic() {
    local out="$work/synthetic"
    mkdir "$out"
    export CHECKED_VECTORS="$out/vectors.tsv"
    python3 -B "$l/verify.py" --vectors > "$CHECKED_VECTORS"
    dependencies alloy alloy_consensus alloy_primitives alloy_eips once_cell node115_archive_block rmp_serde
    local rust=(rustc +1.95.0 --edition 2024 --test -Copt-level=3 -Coverflow-checks=yes -Clto=thin
                -Cllvm-args=-threads=1 -Ccodegen-units=16 "${args[@]}")
    "${rust[@]}" --extern "checked=$work/primary/admission/lib/libchecked.rlib" "$l/tests.rs" -o "$out/admit"
    "$out/admit" --test-threads=1 --nocapture
    "${rust[@]}" src/node115-db/archive-block/tests/binary_payload.rs -o "$out/binary"
    "$out/binary" --test-threads=1 --nocapture
}

if [[ ${3:-} = map ]]; then
    visitor map
else
    admission primary
    admission wide
    synthetic
    visitor primary
    visitor wide
fi
