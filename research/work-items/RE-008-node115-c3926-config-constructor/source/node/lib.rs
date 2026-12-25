//! The consensus configuration of a validator, constructor 0x24b7920 of node #115. MIT.
//! Names are descriptive. The functions `spare` are scaffolding, see README.
use base::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::panic::Location;
use std::sync::{Arc, LazyLock};
use std::sync::atomic::{Ordering, compiler_fence};

/// Ten copies of some code.
macro_rules! ten { ($($code:tt)*) => { $($code)* $($code)* $($code)* $($code)* $($code)* $($code)* $($code)* $($code)* $($code)* $($code)* } }

pub mod fill;
pub mod l1_map;
pub mod node_ips;
pub mod profiled;
use l1_map::L1Map;
use node_ips::NodeIps;
use profiled::ProfiledRwLock;

/// Text cut to 10,000 characters.
pub struct Limited<T>(pub T);
struct Cut<'a, 'b> { out: &'a mut fmt::Formatter<'b>, left: usize }
impl fmt::Write for Cut<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.left = self.left.saturating_sub(s.len());
        self.out.write_str(s)
    }
}
impl<T: fmt::Display> fmt::Display for Limited<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use fmt::Write;
        let mut cut = Cut { out: f, left: 10_000 };
        write!(cut, "{}", self.0)?;
        if cut.left == 0 { cut.out.write_str("[...]")?; }
        Ok(())
    }
}
impl<T: fmt::Debug> fmt::Debug for Limited<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use fmt::Write;
        let mut cut = Cut { out: f, left: 10_000 };
        write!(cut, "{:?}", self.0)?;
        if cut.left == 0 { cut.out.write_str("[...]")?; }
        Ok(())
    }
}

/// The IP address of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ip(pub Ipv4Addr);

/// The address of a validator.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Validator(pub Address);
impl fmt::Debug for Validator {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "{:?}", self.0) }
}

#[repr(C)]
pub struct Profile { a: [u64; 7], node_ip: Ip, signer: Address, z: u64 }
#[repr(C)]
pub struct Staking { a: [u64; 26], validators: L1Map<Address, Profile>, z: [u64; 4] }
impl Staking {
    #[inline(never)]
    pub fn signer_of(&self, who: &Address) -> Address { black_box((self.a[0], *who)).1 }
}
#[repr(C)]
pub struct Exchange { a: [u64; 0x173], b: [u8; 2], chain: Chain, c: [u64; 0x3d], staking: Staking, z: [u64; 0x100] }

/// A secret key. It is cleared when dropped.
pub struct Key([u64; 4]);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe { std::ptr::write_volatile(&mut self.0, [0; 4]) };
        compiler_fence(Ordering::SeqCst);
    }
}
pub struct Wallet { key: Key, rest: [u64; 12], address: Address }

/// The signers of the chain's root validators.
pub fn roots(chain: Chain, staking: &Staking) -> BTreeSet<Address> {
    chain.config().roots.iter().map(|(who, _)| staking.signer_of(who)).collect()
}
pub enum Extra { None, One(Address) }
/// The addresses of the active nodes and of one more.
#[inline(never)]
pub fn active(chain: Chain, staking: &Staking, extra: Extra) -> NodeIps {
    let rows = L1Map::Small(black_box(VecDeque::new()));
    assert!(black_box((chain, staking, &extra)).0 != Chain::Sandbox); // it can unwind, and then drops the rows
    NodeIps::new(rows)
}

static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect());
const TITLE: &str = "CONFIGURATION ERROR";
macro_rules! config_error {
    ($text:literal $(, $value:expr)*) => { panic!(concat!("{}: ", $text), TITLE $(, $value)*) };
}
macro_rules! crit_msg {
    ($text:expr, $first:ident $(, $value:ident)*) => {
        crit(
            Options::default(),
            format_args!(concat!("{} @@ [", stringify!($first), ": {:?}]", $(" @ [", stringify!($value), ": {:?}]",)*), Limited($text), Limited(&$first) $(, Limited(&$value))*),
            Location::caller(),
        )
    };
}

pub struct Config { chain: Chain, validator: Validator, wallet: Wallet, node_ips: Arc<ProfiledRwLock<NodeIps>> }
impl Config {
    #[inline(never)]
    pub fn new(exchange: &Box<Exchange>, wallet: Wallet) -> Self {
        let exchange = &**exchange;
        let address = wallet.address;
        let mut found = None;
        exchange.staking.validators.values().for_each(|profile| {
            if address == profile.signer {
                found = Some((Validator(profile.signer), profile.node_ip));
            }
        });
        let (validator, abci_node_ip) =
            found.unwrap_or_else(|| config_error!("running with wallet that is not a validator, address={:?}", address));
        let chain = exchange.chain;
        let root = roots(chain, &exchange.staking).contains(&{ validator.0 });
        if chain != Chain::Local {
            let public_ip = host().public_ip;
            match public_ip.parse::<Ipv4Addr>() {
                Ok(ip) => {
                    if !root && Ip(ip) != abci_node_ip {
                        config_error!("public_ip does not match abci state. public_ip={} abci_node_ip={:?}", public_ip, abci_node_ip)
                    }
                }
                Err(error) => {
                    crit_msg!(format_args!("could not get public ip, not validating against abci state: {}", error), public_ip, abci_node_ip)
                }
            }
        }
        let node_ips = active(chain, &exchange.staking, Extra::One(validator.0));
        if !root {
            node_ips.get(validator.0).unwrap_or_else(|| config_error!("validator is not in node_ips: {:?}", validator));
        }
        LazyLock::force(&ARGUMENTS);
        Self {
            chain,
            validator,
            wallet,
            node_ips: {
                let lock = ProfiledRwLock::new(node_ips, "node_ips");
                Arc::new(lock)
            },
        }
    }
}

pub fn keep() {
    black_box(Config::new as *const ());
    fill::keep();
}
