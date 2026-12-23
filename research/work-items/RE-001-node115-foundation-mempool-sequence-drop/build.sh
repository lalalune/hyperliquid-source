#!/usr/bin/env bash
set -eu
out=$1
mode=${2:-split}
mkdir "$out"
cp -R research/work-items/RE-011-alt-evm-decoders/harness "$out/model"
lib=$out/model/l/src/lib.rs
node=$out/model/l/src/node.rs
case "$mode" in
    base) ;;
    wire|nested|element|array|retain|both|split)
        sed -i '/use_it::<BuildBlockContext>(b);/a\    use_it::<TransactionSigned>(b);\n    use_it::<Vec<TransactionSigned>>(b);' "$lib"
        ;;
    *) exit 1 ;;
esac
if test "$mode" != base && test "$mode" != wire; then
    # Reuse the MIT wire and memory layouts. Vary when conversion occurs.
    src=research/work-items/RE-011-evm-tx-collect-1768fe0/transactions.rs
    if test "$mode" != nested; then
        sed -i 's/Vec<SignedAuthorizationWire>/Vec<SignedAuthorization>/' "$lib"
        sed -n '/^pub struct Authorization {/,/^impl<A> TxEip7702<A> {/p' "$src" |
            sed '$d; /^pub struct SignedAuthorization {/i #[derive(De)] #[serde(from = "SignedAuthorizationWire")]' >>"$lib"
    else
        sed -i 's/pub struct TxEip7702Wire {/pub struct TxEip7702<A> {/; s/Vec<SignedAuthorizationWire>/Vec<A>/' "$lib"
        sed -n '/^pub struct Authorization {/,/^type TxEip7702Wire = /p' "$src" >>"$lib"
        sed -i 's/Eip7702(Signed<TxEip7702Wire>)/Eip7702(Signed<TxEip7702<SignedAuthorization>>)/; s/Self::Eip7702(Signed::new(t, g))/Self::Eip7702(Signed::new(t.map_auth(), g))/' "$node"
    fi
    cat >>"$lib" <<'RS'
const _: () = {
    assert!(std::mem::size_of::<SignedAuthorizationWire>() == 128);
    assert!(std::mem::size_of::<SignedAuthorization>() == 136);
    assert!(std::mem::size_of::<(state::Time, TransactionSigned)>() == 352);
};
RS
fi
# As in the unit-splits constructor, use fixed windows and retain its address.
if test "$mode" = array || test "$mode" = both || test "$mode" = split; then
    sed -i 's/rows.windows(2).any(|w| w\[0\].0 == w\[1\].0)/rows.array_windows().any(|[a,b]| a.0 == b.0)/' "$out/model/l/src/state.rs"
fi
if test "$mode" = retain || test "$mode" = both || test "$mode" = split; then
    sed -i '/use_it::<BuildBlockContext>(b);/a\    std::hint::black_box(state::L1Map::<Address, Vec<(state::Time, TransactionSigned)>>::from_unique_rows as *const ());' "$lib"
fi
if test "$mode" = split; then
    sed -i '/use_it::<BuildBlockContext>(b);/a\    std::hint::black_box(std::collections::BTreeMap::<Address, Vec<(state::Time, TransactionSigned)>>::split_off::<Address> as *const ());' "$out/model/l/src/lib.rs"
fi
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
cargo +1.95.0 rustc -j2 --release --offline --locked --manifest-path "$out/model/b/Cargo.toml" --target-dir "$out" -- -Clinker=true
