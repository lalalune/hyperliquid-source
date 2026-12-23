//! Node events written as one JSON line per block: the staking, ledger, funding and auction records.
use serde::{Serialize, Serializer};

/// A 20-byte address, written as 0x-prefixed hex.
#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { let mut b = [0u8; 42]; s.serialize_str(hex(&mut b, &self.0)) }
}
#[inline(never)]
fn hex<'a>(out: &'a mut [u8; 42], raw: &[u8; 20]) -> &'a str {
    out[0] = b'0'; out[1] = b'x';
    for (i, b) in raw.iter().enumerate() { out[2 + 2 * i] = b"0123456789abcdef"[(b >> 4) as usize]; out[3 + 2 * i] = b"0123456789abcdef"[(b & 15) as usize]; }
    std::str::from_utf8(out).unwrap()
}
/// A quantity in 1e-8 units, written as a decimal string.
#[derive(Clone, Copy)]
pub struct Amount(pub u64);
impl Serialize for Amount {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&format_args!("{}.{:08}", self.0 / 100_000_000, self.0 % 100_000_000)) }
}
/// Change of one user's ledger; only its size and out-of-line writer matter to the event writer.
pub struct Delta { pub kind: String, pub amount: Amount, pub fee: Amount, pub nonce: u64 }
impl Serialize for Delta {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&format_args!("{}{}{}{}", self.kind, self.amount.0, self.fee.0, self.nonce)) }
}
#[derive(Serialize)]
pub struct FundingPayment { pub coin: String, pub usdc: Amount, pub user: Address, pub szi: Amount }
#[derive(Serialize)]
pub enum Event {
    CDeposit { user: Address, amount: Amount },
    Delegation { user: Address, validator: Address, amount: Amount, is_undelegate: bool },
    CWithdrawal { user: Address, amount: Amount, is_finalized: bool },
    LedgerUpdate { users: Vec<Address>, delta: Delta },
    ValidatorRewards { validator_to_reward: Vec<(Address, Amount)> },
    Funding { deltas: Vec<FundingPayment> },
    GossipPriorityAuctionRestart { slot_id: u64, previous_winner: Option<Address>, end_gas: Option<Amount> },
    CreateSubAccount { user: Address, sub_account: Address, name: String },
}
/// Other records of the same writer; they keep the shared field writers out of line.
#[derive(Serialize)]
pub struct Row { pub time: u64, pub hash: String, pub inner: Event, pub user: Address, pub sz: Amount, pub last: Option<Amount>, pub by: Option<Address>, pub ok: bool }
#[derive(Serialize)]
pub struct Batch { pub height: u64, pub proposer: Address, pub name: String, pub rows: Vec<Row>, pub delta: Delta, pub users: Vec<Address>, pub total: Amount, pub gas: Option<Amount>, pub prev: Option<Address>, pub done: bool,
    pub rewards: Vec<(Address, Amount)>, pub payments: Vec<FundingPayment>, pub ids: Vec<u64>, pub range: (u64, u64) }
#[derive(Serialize)]
pub struct Tail { pub users: Vec<Address>, pub delta: Delta, pub rewards: Vec<(Address, Amount)>, pub payments: Vec<FundingPayment>, pub event: Event }

#[inline(never)]
fn make<T>() -> T { std::hint::black_box(None).unwrap() }
/// Roots: each record is written once. Never run.
pub fn run() {
    std::hint::black_box(serde_json::to_vec(&make::<Batch>()).unwrap());
    std::hint::black_box(serde_json::to_vec(&make::<Tail>()).unwrap());
    std::hint::black_box(serde_json::to_vec(&make::<Event>()).unwrap());
}
