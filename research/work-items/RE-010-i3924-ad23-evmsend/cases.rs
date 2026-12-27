// SPDX-License-Identifier: MIT
//! Synthetic replies at opaque calls. Never loads captured bytes.
use super::*;
use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Stage {
    Index,
    Parse,
    Prepare,
    Commit,
}
#[derive(Default)]
struct Trace {
    calls: Vec<Stage>,
    fail: Option<Stage>,
    panic_at: Option<Stage>,
    prepared: Option<[String; 6]>,
    parsed: Option<(String, Encoding)>,
    forwarded: Option<([u8; 20], Option<u64>, u64, u64, u32, [u8; 32], usize, usize)>,
}
thread_local!(static TRACE: RefCell<Trace> = RefCell::default());

fn step(stage: Stage) -> bool {
    TRACE.with_borrow_mut(|trace| {
        trace.calls.push(stage);
        if trace.panic_at == Some(stage) {
            panic!("synthetic unwind at {stage:?}")
        }
        trace.fail == Some(stage)
    })
}
pub(super) fn token_index(name: &str, tokens: &Tokens) -> Option<usize> {
    if step(Stage::Index) {
        None
    } else {
        boundary::token_index(name, tokens)
    }
}
pub(super) fn parse_recipient(name: &str, encoding: Encoding) -> Result<[u8; 32], Error> {
    TRACE.with_borrow_mut(|t| t.parsed = Some((name.to_owned(), encoding)));
    if step(Stage::Parse) {
        Err(Error::InvalidAddress)
    } else {
        Ok([0xab; 32])
    }
}
pub(super) fn prepare(
    _ex: &Exchange,
    names: [&String; 6],
    evm: Option<Payload>,
) -> Result<Transfer, Error> {
    TRACE.with_borrow_mut(|t| t.prepared = Some(names.map(Clone::clone)));
    if step(Stage::Prepare) {
        return Err(Error::Other([41; 6]));
    }
    Ok(Transfer {
        source_dex: Some(19),
        destination_dex: None,
        token: 37,
        amount: 61,
        evm,
        destination: Address([3; 20]),
        source: None,
    })
}
pub(super) fn commit(
    _ex: &mut Exchange,
    user: &Address,
    tx: Transfer,
    nonce: Option<u64>,
) -> Result<(), Error> {
    assert_eq!(
        (tx.source_dex, tx.destination_dex, tx.token, tx.amount),
        (Some(19), None, 37, 61)
    );
    let p = tx.evm.expect("prepared with payload");
    TRACE.with_borrow_mut(|t| {
        t.forwarded = Some((
            user.0,
            nonce,
            p.nonce,
            p.gas,
            p.destination_chain,
            p.recipient,
            p.data.len(),
            p.data.as_ptr() as usize,
        ))
    });
    if step(Stage::Commit) {
        Err(Error::Other([73; 6]))
    } else {
        Ok(())
    }
}

struct Owner(Vec<u8>, Arc<AtomicUsize>);
impl AsRef<[u8]> for Owner {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.1.fetch_add(1, Ordering::SeqCst);
    }
}

const ID: usize = 0x1234_5678_90ab_cdef;
const NONCE: u64 = 0xfedc_ba98_7654_3210;
const USER: Address = Address([0x37; 20]);

fn fixture(n: usize) -> (Exchange, Action, Arc<AtomicUsize>) {
    TRACE.with_borrow_mut(|t| *t = Trace::default());
    let count = Arc::new(AtomicUsize::new(0));
    let bytes = Bytes::from_owner(Owner(vec![0x45; n], count.clone()));
    let action = Action {
        signature_chain_id: [2, 3, 4, 5],
        chain: Chain::Testnet,
        token: Text("tok".into()),
        amount: Text("17.4".into()),
        source_dex: Text("source".into()),
        recipient: Text("dest".into()),
        encoding: Encoding::Base58,
        destination_chain: 0xdead_beef,
        gas: 1_000_000,
        data: Data(bytes),
        nonce: NONCE,
    };
    let ex = Exchange {
        prefix: [0; 0x80],
        special: None,
        tokens: Tokens(Some(ID)),
        reserved: [0; DISABLED - 0x90 - size_of::<Tokens>()],
        disabled: false,
    };
    (ex, action, count)
}

fn releases_once(action: Action, count: Arc<AtomicUsize>) {
    // The input remains live across both successful and failed calls.
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert!(action.data.0.iter().all(|x| *x == 0x45));
    drop(action);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[test]
fn success_arguments_and_ownership() {
    for (special, want) in [
        (None, "0x2000000000000000000000001234567890abcdef"),
        (Some(ID), "0x2222222222222222222222222222222222222222"),
        (Some(0), "0x2000000000000000000000001234567890abcdef"),
    ] {
        for encoding in [Encoding::Hex, Encoding::Base58] {
            for (n, gas) in [(0, 0), (1, 999_999), (1024, 1_000_000)] {
                let (mut ex, mut act, count) = fixture(n);
                ex.special = special;
                act.encoding = encoding;
                act.token.0 = "é".repeat(50);
                act.recipient.0 = "r".repeat(100);
                act.gas = gas;
                let ptr = act.data.0.as_ptr() as usize;
                send_to_evm(&mut ex, &USER, &act).unwrap();
                TRACE.with_borrow(|t| {
                    assert_eq!(
                        t.calls,
                        [Stage::Index, Stage::Parse, Stage::Prepare, Stage::Commit]
                    );
                    assert_eq!(
                        t.prepared,
                        Some([
                            want.into(),
                            "source".into(),
                            "spot".into(),
                            act.token.0.clone(),
                            "17.4".into(),
                            String::new()
                        ])
                    );
                    assert_eq!(t.parsed, Some((act.recipient.0.clone(), encoding)));
                    assert_eq!(
                        t.forwarded,
                        Some((
                            USER.0,
                            Some(NONCE),
                            NONCE,
                            gas,
                            0xdead_beef,
                            [0xab; 32],
                            n,
                            ptr
                        ))
                    );
                });
                releases_once(act, count);
            }
        }
    }
}

#[test]
fn ordered_length_halt_and_token_checks() {
    let (mut ex, mut act, count) = fixture(1025);
    act.token.0 = "é".repeat(50) + "!";
    act.recipient.0 = "r".repeat(101);
    ex.disabled = true;
    assert!(matches!(
        send_to_evm(&mut ex, &USER, &act),
        Err(Error::LongText(_))
    ));
    act.token.0.pop();
    assert!(matches!(
        send_to_evm(&mut ex, &USER, &act),
        Err(Error::Disabled)
    ));
    TRACE.with_borrow(|t| assert!(t.calls.is_empty()));
    ex.disabled = false;
    ex.tokens = Tokens(None);
    for token in [String::new(), "é".repeat(50)] {
        act.token.0 = token;
        let Err(Error::Unknown(owned)) = send_to_evm(&mut ex, &USER, &act) else {
            panic!()
        };
        assert_eq!(owned, act.token.0);
        if !owned.is_empty() {
            assert_ne!(owned.as_ptr(), act.token.0.as_ptr())
        }
    }
    ex.tokens = Tokens(Some(0));
    assert!(matches!(
        send_to_evm(&mut ex, &USER, &act),
        Err(Error::LongText(_))
    ));
    TRACE.with_borrow(|t| assert_eq!(t.calls, [Stage::Index; 3]));
    releases_once(act, count);
}

#[test]
fn recipient_before_numeric_before_data() {
    for gas in [
        1_000_000u64,
        1_000_001,
        0x0ccc_cccc_cccc_cccb,
        0x0ccc_cccc_cccc_cccc,
        u64::MAX,
    ] {
        let (mut ex, mut act, count) = fixture(1025);
        act.gas = gas;
        TRACE.with_borrow_mut(|t| t.fail = Some(Stage::Parse));
        assert!(matches!(
            send_to_evm(&mut ex, &USER, &act),
            Err(Error::InvalidAddress)
        ));
        TRACE.with_borrow_mut(|t| t.fail = None);
        let result = send_to_evm(&mut ex, &USER, &act);
        match gas {
            1_000_000 => assert!(matches!(result, Err(Error::LongData(_)))),
            1_000_001 | 0x0ccc_cccc_cccc_cccb => assert!(matches!(result, Err(Error::GasLimit))),
            _ => assert!(matches!(result,Err(Error::Overflow(n)) if n==gas)),
        }
        TRACE.with_borrow(|t| {
            assert_eq!(
                t.calls,
                [Stage::Index, Stage::Parse, Stage::Index, Stage::Parse]
            )
        });
        releases_once(act, count);
    }
}

#[test]
fn propagation_and_cleanup() {
    for stage in [Stage::Index, Stage::Parse, Stage::Prepare, Stage::Commit] {
        for unwind in [false, true] {
            let (mut ex, act, count) = fixture(32);
            TRACE.with_borrow_mut(|t| {
                if unwind {
                    t.panic_at = Some(stage)
                } else {
                    t.fail = Some(stage)
                }
            });
            let result = catch_unwind(AssertUnwindSafe(|| send_to_evm(&mut ex, &USER, &act)));
            if unwind {
                assert!(result.is_err());
            } else {
                match (stage, result.unwrap()) {
                    (Stage::Index, Err(Error::Unknown(s))) => assert_eq!(s, "tok"),
                    (Stage::Parse, Err(Error::InvalidAddress)) => {}
                    (Stage::Prepare, Err(Error::Other(v))) => assert_eq!(v, [41; 6]),
                    (Stage::Commit, Err(Error::Other(v))) => assert_eq!(v, [73; 6]),
                    _ => panic!("unexpected stage result"),
                }
            }
            let stages = [Stage::Index, Stage::Parse, Stage::Prepare, Stage::Commit];
            TRACE.with_borrow(|t| assert_eq!(t.calls, &stages[..=stage as usize]));
            releases_once(act, count);
        }
    }
}
