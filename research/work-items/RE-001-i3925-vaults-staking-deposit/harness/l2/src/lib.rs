#![allow(dead_code)]
#[repr(C)]
pub struct State {
    pub context: Context,
    pub spot: Spot,
    pub pad: [u8; 0x7c0 - 0x80 - 0x5d0],
    pub sink: SinkA,
    pub pad8: [u8; 0x170a - 0x800],
    pub kind: u8,
    pub padk: [u8; 0x1b20 - 0x228 - 0x170b],
    pub staking: Staking,
    pub padfd0: [u8; 0x4648 - 0x1b40],
    pub books: Books,
}
type Moved = usize;
fn moved(token: usize) -> Moved {
    token
}
impl State {
    fn log_transfer(&mut self, user: User, token: usize, amount: u64) {
        self.sink.log(TransferLog { context: &self.context, kind: self.kind, user, amount, token, meta: &self.spot.meta });
    }
}
#[inline(never)]
fn staking_deposit(user: &User, amount: u64, ex: &mut State) -> Result<(), L1Err> {
    counted(ex, |ex| {
        let amount = check_amount(amount)?;
        transfer(user, amount, ex).map(|token| ex.log_transfer(*user, token, amount))
    })
}
include!("../../l/src/body.rs");
