//! Static #115 cancellation iterator probe. Only the generated IntoIter::fold is claimed.
#[allow(dead_code)]
#[path = "../RE-006-node115-orderbook-cancel-by-id-match/lib_jem.rs"]
mod book;
use book::{Cancel, ExM, L1Err, OrderId, Origin, User};
#[repr(C)]
pub struct Key {
    asset: u32,
    id: OrderId,
}
type Reply = Vec<Result<(), L1Err>>;
#[inline(never)]
#[no_mangle]
pub fn apply(ex: &mut ExM, origin: Origin, user: &User, flag: bool, rows: Vec<Key>) -> Reply {
    rows.into_iter()
        .map(|Key { asset, id }| {
            book::cancel_c::ob_cancel_order_t2c6ad70(
                ex,
                origin,
                Cancel {
                    user,
                    asset: &asset,
                    id: &id,
                    check: &flag,
                },
            )?;
            Ok(())
        })
        .collect()
}
fn main() {
    std::hint::black_box((apply as fn(_, _, _, _, _) -> _, book::KEEP));
}
