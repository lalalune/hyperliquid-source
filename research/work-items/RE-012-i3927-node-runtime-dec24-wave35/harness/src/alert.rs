//! Alert on validator to signer changes, node #115 0x5a70660.
use crate::changes::differences;
use base::{critical, l1_map::L1Map, lock::{Label, Lock}, Address, Options, Staking};
use std::{fmt, hint::black_box, panic::Location, sync::Arc};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }
#[repr(C)]
pub struct Node { a: [u64; 5], height: u64, b: [u8; 0xb6a], chain: Chain, c: [u8; 0x1ed], staking: Staking }
pub struct Context<'a> { node: &'a Node }
/// What the lock protects is not seen here; the lock follows it.
#[repr(C)]
pub struct Shared { data: [u64; 38], lock: Lock }
#[repr(C)]
pub struct Firewall { off: bool, own: Address, c: [u64; 1], shared: Arc<Shared> }
#[repr(C)]
pub struct Signers { a: [u64; 2], map: L1Map<Address, Address> }
#[inline(never)]
fn watch(shared: &Shared, own: &Address, context: &Context<'_>, staking: &Staking, extra: &u64, label: &Label) {
    black_box((shared, own, context.node.height, staking, extra));
    if let Label::Text(t) = label { black_box(t); }
    if black_box(false) { panic!() }
}

/// Text cut after a number of characters.
struct Limited<'a>(fmt::Arguments<'a>);
impl fmt::Display for Limited<'_> {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        black_box(10_000);
        if black_box(false) { f.write_str("[...]")? }
        write!(f, "{}", self.0)
    }
}
macro_rules! critical_message {
    ($($text:tt)*) => { critical(Options::default(), format_args!("{}", Limited(format_args!($($text)*))), Location::caller()) };
}

/// Another user of the lock.
#[inline(never)]
pub fn other(shared: &Shared, value: &mut u64) { shared.lock.with(|| *value += 1, 1); }

#[inline(never)]
pub fn firewall_alert(context: &Context<'_>, firewall: &Firewall, signers: &Signers, extra: &u64) {
    let node = context.node;
    if node.height % 10_000 != 0 || node.chain != Chain::Mainnet || firewall.off { return; }
    let staking = &node.staking;
    let own = &firewall.own;
    let shared = &*firewall.shared;
    {
        let label = Label::Text("firewall_ips_alert");
        shared.lock.with(|| watch(shared, own, context, staking, extra, &label), 0);
    }
    let expected = crate::changes::copied(&signers.map);
    let current = crate::changes::signers(staking);
    let changes = differences(&expected, &current);
    if changes.len() >= 2 {
        critical_message!("unexpected validator and signer changes: {:?}", changes);
    }
}
