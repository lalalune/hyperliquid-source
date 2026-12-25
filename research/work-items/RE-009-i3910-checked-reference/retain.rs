// Materialize the independent owners of the two map layers and transaction
// vectors. Taking real function addresses lets LLVM decide what to share.
fn retain() {
    use state::L1Map;
    use std::{
        collections::{BTreeMap, btree_map::IntoIter},
        hint::black_box,
        ptr::drop_in_place,
    };
    type Input = ReadPrecompileInput;
    type Output = ReadPrecompileResult;
    type Inner = L1Map<Input, Output>;
    black_box(drop_in_place::<[(Address, Inner)]> as *const ());
    black_box(drop_in_place::<IntoIter<Address, Inner>> as *const ());
    black_box(<IntoIter<Address, Inner> as Iterator>::next as *const ());
    black_box(drop_in_place::<BTreeMap<Address, Inner>> as *const ());
    black_box(drop_in_place::<L1Map<Address, Inner>> as *const ());
    black_box(<IntoIter<Input, Output> as Iterator>::next as *const ());
    black_box(drop_in_place::<IntoIter<Input, Output>> as *const ());
    black_box(drop_in_place::<BTreeMap<Input, Output>> as *const ());
    black_box(drop_in_place::<[(Input, Output)]> as *const ());
    black_box(drop_in_place::<TransactionWire> as *const ());
    black_box(drop_in_place::<Vec<TransactionWire>> as *const ());
    // RE-011-evm-node-drops-23046c0 identified separate signed drops.
    black_box(drop_in_place::<Signed<TxEip2930Wire>> as *const ());
    black_box(drop_in_place::<Signed<TxEip1559Wire>> as *const ());
    black_box(drop_in_place::<TxEip4844Wire> as *const ());
    black_box(drop_in_place::<TxEip7702Wire> as *const ());
    black_box(drop_in_place::<TransactionSigned> as *const ());
    black_box(drop_in_place::<Vec<Header>> as *const ());
}
