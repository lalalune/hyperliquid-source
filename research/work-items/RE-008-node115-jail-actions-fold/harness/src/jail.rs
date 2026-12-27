use up::*;

/// 40 bytes, only the address is read.
#[repr(C)]
pub struct Row {
    pub user: Address,
    pub gap: u32,
    pub rest: [u64; 2],
}

/// The fold of this map is 0x294af20, the collector around it 0x2378130.
#[inline(never)]
pub fn actions(rows: &[Row], wallet: &Wallet, mainnet: &bool, until: &Time) -> Vec<Signed> {
    rows.iter().map(|row| sign_now(wallet, *mainnet, Action::Validator(ValidatorAction::Jail(row.user, *until)))).collect()
}

/// Not compared: a second user of the action's drop.
#[inline(never)]
pub fn discard(rows: Vec<Signed>) {
    drop(rows)
}
