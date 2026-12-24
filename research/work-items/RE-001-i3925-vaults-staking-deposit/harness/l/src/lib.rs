#![allow(dead_code)]
#[repr(C)]
pub struct State {
    pub context: Context,
    pub spot: Spot,
    pub pad: [u8; 0xb9a - 0x80 - 0x5d0],
    pub kind: u8,
    pub sink: SinkA,
    pub padbdb: [u8; 0xd88 - 0xbdb],
    pub staking: Staking,
    pub padfd0: [u8; 0x3ad8 - 0xfd0],
    pub books: Books,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(State, spot) == 0x80 && offset_of!(State, kind) == 0xb9a && offset_of!(State, sink) == 0xb9b);
    assert!(offset_of!(State, staking.stakes) == 0xfb0 && offset_of!(State, books) == 0x3ad8);
    assert!(offset_of!(State, context.depth) == 0x58 && offset_of!(State, context.time) == 0x60);
};
/// This layout has no second sink call, so the token is not needed after the transfer.
type Moved = ();
fn moved(_: usize) -> Moved {}
#[inline(never)]
fn staking_deposit(user: &User, amount: u64, ex: &mut State) -> Result<(), L1Err> {
    counted(ex, |ex| {
        let amount = check_amount(amount)?;
        transfer(user, amount, ex)
    })
}
include!("body.rs");
