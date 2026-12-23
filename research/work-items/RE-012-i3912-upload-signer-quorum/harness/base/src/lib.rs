//! Interfaces of the callees that live in another crate of node #115. Nothing here checks a signature. MIT.
use std::collections::BTreeSet;
use std::fmt::{self, Debug, Display, Formatter, Write};
use std::hint::black_box;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
/// The second list holds its addresses in a type of its own.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Signer(pub Address);
#[derive(Clone, Copy)]
pub struct Hash(pub [u8; 32]);
/// Two 256-bit words and the recovery value.
pub struct Signature { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }

impl Display for Address {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result { black_box(|f: &mut Formatter<'_>| f.write_str(""))(f) }
}
impl Debug for Signature {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result { black_box(|f: &mut Formatter<'_>| f.write_str(""))(f) }
}

/// Stands for the recovery at 0x1536a90.
#[inline(never)]
pub fn recover(signature: &Signature, hash: Hash) -> anyhow::Result<Address> {
    black_box((|_, _| Ok(Address([0; 20]))) as fn(&Signature, Hash) -> anyhow::Result<Address>)(signature, hash)
}
/// Stands for the first list at 0x14cd400.
#[inline(never)]
pub fn first_list(chain: Chain) -> BTreeSet<Address> {
    black_box((|_| BTreeSet::new()) as fn(Chain) -> BTreeSet<Address>)(chain)
}

/// The second list with its two thresholds; both are 1 in the node.
pub struct Listed { pub signers: BTreeSet<Signer>, pub needed: usize, pub other: usize }
#[inline(never)]
fn list(keys: &[Address]) -> Listed { Listed { signers: keys.iter().copied().map(Signer).collect(), needed: 1, other: 1 } }
/// Stand for 0x64efcb0 and 0x64efc80, filled by 0x14c4020 and 0x14c4570.
pub static LISTED: LazyLock<Listed> = LazyLock::new(|| list(black_box(&[])));
pub static MAINNET_LISTED: LazyLock<Listed> = LazyLock::new(|| list(black_box(&[Address([1; 20])])));

/// At most 10,000 bytes of a value.
pub struct Limited<T>(pub T);
struct LimitedWriter<'a, 'b> { out: &'a mut Formatter<'b>, remaining: usize }
impl Write for LimitedWriter<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.remaining == 0 { return Ok(()); }
        let (prefix, left) = if let Some(left) = self.remaining.checked_sub(text.len()) {
            (text, left)
        } else {
            let mut end = self.remaining;
            while !text.is_char_boundary(end) { end -= 1; }
            (&text[..end], 0)
        };
        self.remaining = left;
        self.out.write_str(prefix)
    }
}
impl<T: Display> Display for Limited<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut writer = LimitedWriter { out: f, remaining: 10_000 };
        write!(writer, "{}", self.0)?;
        if writer.remaining == 0 { writer.out.write_str("[...]") } else { Ok(()) }
    }
}
impl<T: Debug> Debug for Limited<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut writer = LimitedWriter { out: f, remaining: 10_000 };
        write!(writer, "{:?}", self.0)?;
        if writer.remaining == 0 { writer.out.write_str("[...]") } else { Ok(()) }
    }
}

/// Stands for 0x64f0190 with its initialiser 0x15689d0.
static PROGRAM: LazyLock<String> = LazyLock::new(|| black_box(String::new as fn() -> String)());

pub fn program() -> &'static str { PROGRAM.as_str() }

pub fn listed(chain: Chain) -> &'static LazyLock<Listed> {
    match chain {
        Chain::Mainnet => &MAINNET_LISTED,
        _ => &LISTED,
    }
}

pub fn is_listed(chain: Chain, voter: Signer) -> bool { listed(chain).signers.contains(&voter) }

/// Whether warnings are also written to standard error. Nothing sets it, so whole-program optimisation removes the
/// branch. Inferred: the node keeps no trace of the condition itself, only of blocks that were there, see the README.
static WARN_TO_STDERR: AtomicBool = AtomicBool::new(false);

pub fn warn_to_stderr() -> bool { WARN_TO_STDERR.load(Ordering::Relaxed) }
