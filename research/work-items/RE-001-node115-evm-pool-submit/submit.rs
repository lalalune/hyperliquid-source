use std::sync::Arc;
type Address = [u8; 20];
type Hash = [u8; 32];
#[repr(C)]
pub struct State {
    prefix: [u64; 1096],
    small: Pool,
    middle: [u64; 113],
    big: Pool,
}
#[repr(C)]
pub struct Clock([u64; 12], Time);
#[repr(C)]
pub struct Context<'a>(&'a Clock);
#[repr(C)]
pub struct Batch(Tx, Address);
#[repr(C)]
pub struct Fees {
    prefix: [u64; 19],
    base: u64,
    mid: [u64; 18],
    x: Arc<[u64; 256]>,
    more: [u64; 26],
    y: Arc<Vec<u8>>,
}
#[repr(u16)]
pub enum Status {
    Missing = 356,
    Found = 418,
    Payload(Hash),
}
unsafe extern "Rust" {
    fn imported_digest(tx: &Tx) -> &Hash;
    fn fees(big: bool, context: &Context, prefix: &[u64; 1096]) -> Fees;
    fn imported_trim(pool: &mut Pool, prefix: &[u64; 1096], fee: u64, tag: &str);
}
#[unsafe(no_mangle)]
pub unsafe fn submit(state: &mut State, big: bool, batch: Batch, ctx: &Context) -> Status {
    let owner = batch.1;
    let tx = batch.0;
    let key = *digest(&tx);
    let sent = tx;
    let pool = if big {
        &mut state.big
    } else {
        &mut state.small
    };
    let now = ctx.0.1;
    if add(pool, &now, batch.1, sent, true) {
        let fee = unsafe { fees(big, ctx, &state.prefix) }.base;
        unsafe { trim(pool, &state.prefix, fee, if big { "big" } else { "small" }) };
    }
    if contains(pool, &owner, &key) {
        Status::Found
    } else {
        Status::Missing
    }
}

#[inline(never)]
fn digest(tx: &Tx) -> &Hash {
    unsafe { imported_digest(tx) }
}

#[inline(never)]
unsafe fn trim(pool: &mut Pool, prefix: &[u64; 1096], fee: u64, tag: &str) {
    unsafe { imported_trim(pool, prefix, fee, tag) }
}

#[unsafe(no_mangle)]
pub unsafe fn reinsert(pool: &mut Pool, now: &Time, owner: Address, tx: Tx) -> bool {
    add(pool, now, owner, tx, false)
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(State, small) == 0x2240);
    assert!(offset_of!(State, big) == 0x25f0);
    assert!(offset_of!(Batch, 1) == 336);
    assert!(offset_of!(Clock, 1) == 96);
    assert!(size_of::<Fees>() == 0x210);
    assert!(offset_of!(Fees, base) == 0x98);
    assert!(offset_of!(Fees, x) == 0x130);
    assert!(offset_of!(Fees, y) == 0x208);
};
