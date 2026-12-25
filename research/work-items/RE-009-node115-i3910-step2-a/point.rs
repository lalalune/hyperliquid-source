// MIT. RE-009 #3910. Specialize the point task's *inner* result.
// The build prefixes the established archive layout model and ReaderError.
// Keep both Vec<T>s ordinary so rustc generates the unwind paths itself.
type Point = Result<BlockAndReceipts, ReaderError>;
const _: () = {
    assert!(size_of::<Point>() == 992);
    assert!(size_of::<ReaderError>() == 32);
    assert!(std::mem::offset_of!(EvmBlock, body) == 816);
    assert!(std::mem::offset_of!(rethp::Header, extra_data) == 64);
};

#[unsafe(no_mangle)]
pub static POINT: unsafe fn(*mut Point) = drop::<Point>;

fn main() {
    // Retain users of both transaction and receipt drop glue. With an
    // isolated Result alone rustc can inline a different set of callees.
    std::hint::black_box(POINT);
    std::hint::black_box([
        drop::<Vec<rethp::TransactionSigned>> as *const (),
        drop::<Vec<rethp::Header>> as *const (),
        drop::<[(Input, Output)]> as *const (),
        drop::<BlockBody> as *const (),
        drop::<Vec<Receipt>> as *const (),
        drop::<Vec<SystemTx>> as *const (),
        drop::<Receipt> as *const (),
        drop::<[Receipt]> as *const (),
        drop::<TransactionWire> as *const (),
        drop::<Vec<TransactionWire>> as *const (),
        drop::<Vec<Option<Receipt>>> as *const (),
        drop::<std::collections::btree_map::IntoIter<Input, Output>> as *const (),
        drop::<Calls> as *const (),
        drop::<[(Address, Inner)]> as *const (),
        drop::<std::collections::btree_map::IntoIter<Address, Inner>> as *const (),
    ]);
}

#[cfg(test)]
mod cases;
