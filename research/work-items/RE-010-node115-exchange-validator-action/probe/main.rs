//! Validator-signed action for an exchange record, as rebuilt for node #115.
//!
//! Independently written. Type and function names are descriptive, not recovered.
//! Functions marked `Contract` only fix the calling convention of a node
//! function; their bodies are placeholders and are not compared.
#![allow(dead_code)]
use std::any::Any;
use std::hint::black_box;
use std::ptr::NonNull;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
struct Address([u8; 20]);

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
enum Chain { Local, Testnet, Sandbox, Mainnet, Other }

/// 112 bytes, 16-byte alignment. The tag of `Denied` and the first free tag,
/// 0x1a2, are observed here; the payloads are placeholders.
#[repr(u16)]
enum Error {
    First = 0,
    Boxed(Box<dyn Any + Send>) = 0x3d,
    Denied = 0x95,
    Owned(String, String, Vec<u128>) = 0xf0,
    Text(String) = 0x160,
    Last([u16; 3], [u128; 6]) = 0x1a1,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind { A, B, C, D }

#[repr(C)]
struct Flagged { kind: Kind, rest: [u64; 3] }

/// 240 bytes. The payloads are placeholders; the variant count, the variant that
/// holds the niche (77) and the flag of variant 73 are observed.
enum Action {
    V0(Vec<u64>), V1(u64), V2(String), V3(Box<dyn Any + Send>),
    V4(Vec<[u64; 3]>), V5([u64; 6]), V6(Vec<u64>), V7(u64),
    V8(String), V9(Box<dyn Any + Send>), V10(Vec<[u64; 3]>), V11([u64; 12]),
    V12(Vec<u64>), V13(u64), V14(String), V15(Box<dyn Any + Send>),
    V16(Vec<[u64; 3]>), V17([u64; 18]), V18(Vec<u64>), V19(u64),
    V20(String), V21(Box<dyn Any + Send>), V22(Vec<[u64; 3]>), V23([u64; 4]),
    V24(Vec<u64>), V25(u64), V26(String), V27(Box<dyn Any + Send>),
    V28(Vec<[u64; 3]>), V29([u64; 10]), V30(Vec<u64>), V31(u64),
    V32(String), V33(Box<dyn Any + Send>), V34(Vec<[u64; 3]>), V35([u64; 16]),
    V36(Vec<u64>), V37(u64), V38(String), V39(Box<dyn Any + Send>),
    V40(Vec<[u64; 3]>), V41([u64; 2]), V42(Vec<u64>), V43(u64),
    V44(String), V45(Box<dyn Any + Send>), V46(Vec<[u64; 3]>), V47([u64; 8]),
    V48(Vec<u64>), V49(u64), V50(String), V51(Box<dyn Any + Send>),
    V52(Vec<[u64; 3]>), V53([u64; 14]), V54(Vec<u64>), V55(u64),
    V56(String), V57(Box<dyn Any + Send>), V58(Vec<[u64; 3]>), V59([u64; 20]),
    V60(Vec<u64>), V61(u64), V62(String), V63(Box<dyn Any + Send>),
    V64(Vec<[u64; 3]>), V65([u64; 6]), V66(Vec<u64>), V67(u64),
    V68(String), V69(Box<dyn Any + Send>), V70(Vec<[u64; 3]>), V71([u64; 12]),
    V72(Vec<u64>), V73(Flagged), V74(String), V75(Box<dyn Any + Send>),
    V76(Vec<[u64; 3]>), V77(Inner), V78(Vec<u64>), V79(u64),
    V80(String), V81(Box<dyn Any + Send>), V82(Vec<[u64; 3]>), V83([u64; 4]),
    V84(Vec<u64>), V85(u64), V86(String), V87(Box<dyn Any + Send>),
    V88(Vec<[u64; 3]>), V89([u64; 10]), V90(Vec<u64>), V91(u64),
    V92(String), V93(Box<dyn Any + Send>), V94(Vec<[u64; 3]>), V95([u64; 16]),
    V96(Vec<u64>), V97(u64), V98(String), V99(Box<dyn Any + Send>),
    V100(Vec<[u64; 3]>), V101([u64; 2]), V102(Vec<u64>), V103(u64),
    V104(String), V105(Box<dyn Any + Send>), V106(Vec<[u64; 3]>), V107([u64; 8]),
    V108(Vec<u64>), V109(u64), V110(String), V111(Box<dyn Any + Send>),
    V112(Vec<[u64; 3]>), V113([u64; 14]),
}

enum Inner {
    I0(Vec<u64>), I1([u64; 28], u64), I2(String), I3(Vec<u128>),
    I4(u64), I5(Vec<u64>), I6([u64; 28]), I7(String),
    I8(Vec<u128>), I9(u64), I10(Vec<u64>), I11([u64; 28]),
    I12(String), I13(Vec<u128>), I14(u64), I15(Vec<u64>),
    I16([u64; 28]), I17(String), I18(Vec<u128>), I19(u64),
}

impl Clone for Action {
    /// Contract: 0x565a210.
    #[inline(never)]
    fn clone(&self) -> Action {
        assert!(black_box(self as *const _ as usize) != 8);
        unsafe { std::ptr::read(black_box(self)) }
    }
}

// --- listed signers ---------------------------------------------------------

#[derive(Clone, Copy)]
struct Root { node: NonNull<u8>, height: usize }

enum Search { Found(Root, usize), Missing(Root, usize) }

/// Contract: the B-tree search at 0x149e4b0.
#[inline(never)]
fn search(root: Root, key: &Address) -> Search {
    black_box((root, key));
    assert!(root.height != black_box(99));
    black_box(Search::Missing(root, 0))
}

struct Signers { root: Option<Root>, len: usize }

impl Signers {
    fn contains(&self, key: &Address) -> bool {
        match self.root {
            None => false,
            Some(root) => matches!(search(root, key), Search::Found(..)),
        }
    }
}

/// A listed signer set and its two threshold words.
#[repr(C)]
struct Panel { signers: Signers, thresholds: [u64; 2] }

unsafe impl Send for Panel {}
unsafe impl Sync for Panel {}

unsafe extern "Rust" {
    static MAINNET_PANEL: LazyLock<Panel>;
    static OTHER_PANEL: LazyLock<Panel>;
    /// Contract: the active validator key of a signer, 0x36ca5b0.
    fn validator_key(state: &Validators, user: &Address, epoch: u64) -> Result<[u8; 32], Error>;
}

fn panel(chain: Chain) -> &'static LazyLock<Panel> {
    unsafe { if chain == Chain::Mainnet { &MAINNET_PANEL } else { &OTHER_PANEL } }
}

fn listed(chain: Chain, user: &Address) -> bool {
    let panel: &Panel = panel(chain);
    let user = *user;
    panel.signers.contains(&user)
}

// --- records ----------------------------------------------------------------

#[repr(C)]
struct Votes([u64; 57]);

#[repr(C)]
struct Validators([u64; 11]);

/// `WIDE` further words in front of the chain byte separate the two copies.
#[repr(C)]
struct Exchange<const WIDE: usize> {
    head: [u64; 18],
    wide: [u64; WIDE],
    a: [u64; (0xb98 - 0x90) / 8],
    b: [u8; 2],
    chain: Chain,
    c: [u64; (0x3d40 - 0xba0) / 8],
    votes: Votes,
    validators: Validators,
    epoch: u64,
}

struct Voter { key: Option<[u8; 32]>, listed: bool, user: Address }

/// What the voting step borrows from the exchange.
struct Parts<'a> { validators: &'a Validators, votes: &'a mut Votes }

struct Removed([u64; 3]);

impl Drop for Removed {
    /// Contract: 0x5247710.
    #[inline(never)]
    fn drop(&mut self) {
        assert!(self.0[0] != black_box(77));
        self.0[1] = black_box(1);
    }
}

mod steps {
    use super::*;

    /// Contract: run a step with the panel's thresholds cleared, 0x53d6c50 and 0x53d6b30.
    #[inline(never)]
    pub(super) fn with_cleared<R>(chain: Chain, step: impl FnOnce(&Panel) -> R) -> R {
        let Signers { root, len } = panel(chain).signers;
        assert!(len != black_box(5));
        step(&Panel { signers: Signers { root: black_box(root), len }, thresholds: [0; 2] })
    }

    /// Contract: record a vote and return the action once it passes, 0x57c8f60.
    #[inline(never)]
    pub(super) fn vote(votes: &mut Votes, action: Action, voter: &Voter, validators: &Validators, panel: &Panel) -> Option<Action> {
        assert!(panel.signers.len != black_box(7));
        black_box((voter, validators, panel));
        votes.0[1] = 3;
        Some(black_box(action))
    }

    impl Votes {
        /// Contract: forget the round that just passed, 0x5375fa0.
        #[inline(never)]
        #[track_caller]
        pub(super) fn clear(&mut self, panel: &Panel) -> Option<Removed> {
            assert!(panel.signers.len != black_box(7));
            black_box(panel);
            self.0[2] = 1;
            black_box(None)
        }
    }
}

/// Contract: apply a passed action, 0x5397b50 and 0x538cd30.
#[inline(never)]
fn apply<const WIDE: usize>(action: Action, exchange: &mut Exchange<WIDE>) -> Result<(), Error> {
    black_box(&action);
    exchange.head[0] += 1;
    if black_box(exchange.head[0]) == 3 { Err(Error::Denied) } else { Ok(()) }
}

// --- the compared function --------------------------------------------------

/// These actions pass on a simple vote: the panel's thresholds do not apply.
fn skips_panel(action: &Action) -> bool {
    matches!(
        action,
        Action::V10(..) | Action::V31(..) | Action::V84(..) | Action::V73(Flagged { kind: Kind::B, .. })
    )
}

fn with_panel<R>(chain: Chain, step: impl FnOnce(&Panel) -> R) -> R {
    step(panel(chain))
}

/// Vote on `action` as `user`. Returns whether the vote made it pass and apply.
#[inline(never)]
fn validator_action<const WIDE: usize>(
    exchange: &mut Exchange<WIDE>,
    user: &Address,
    action: Action,
) -> Result<bool, Error> {
    let epoch = exchange.epoch;
    let chain = exchange.chain;
    let listed = listed(chain, user);
    let key = unsafe { validator_key(&exchange.validators, user, epoch) }.ok();
    if key.is_none() && !listed {
        return Err(Error::Denied);
    }
    let passed = 'vote: {
        let voter = Voter { key, listed, user: *user };
        let simple = skips_panel(&action);
        let passed = if !simple {
            let parts = Parts { validators: &exchange.validators, votes: &mut exchange.votes };
            with_panel(chain, move |panel: &Panel| steps::vote(parts.votes, action, &voter, parts.validators, panel))
        } else {
            let parts = Parts { validators: &exchange.validators, votes: &mut exchange.votes };
            steps::with_cleared(chain, move |panel: &Panel| steps::vote(parts.votes, action, &voter, parts.validators, panel))
        };
        let Some(action) = passed else { break 'vote false };
        if !simple {
            exchange.votes.clear(panel(chain));
        } else {
            steps::with_cleared(chain, |panel| {
                exchange.votes.clear(panel);
            });
        }
        apply(action.clone(), exchange)?;
        true
    };
    Ok(passed)
}

type Entry<const WIDE: usize> = fn(&mut Exchange<WIDE>, &Address, Action) -> Result<bool, Error>;

#[used]
static NARROW: Entry<0> = validator_action::<0>;
#[used]
static WIDE: Entry<{ 0xb70 / 8 }> = validator_action::<{ 0xb70 / 8 }>;

fn main() {}
