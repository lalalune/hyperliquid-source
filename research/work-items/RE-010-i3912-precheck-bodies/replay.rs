//! Synthetic replay linked against the exact rlib used for both candidate bodies.
//! Fixture identifiers are equality labels. No authentication code runs here.
use p::{
    Account, Accounts, Action, Address, Chain, Context, EpochStates, Exchange, ListedSet, Narrow,
    Root, Search, SignatureSlot, SignerClass, UserEntry, UserError, Wide, Wrapper, precheck_narrow,
    precheck_wide,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::mem::{align_of, offset_of, size_of};
use std::panic::{self, AssertUnwindSafe};
use std::sync::LazyLock;

const USER: Address = Address([33; 20]);

fn label(id: u8) -> Address {
    Address([id; 20])
}

fn layout() {
    assert_eq!(size_of::<Address>(), 20);
    assert_eq!(size_of::<Option<Address>>(), 21);
    assert_eq!(size_of::<Action>(), 312);
    assert_eq!(size_of::<SignatureSlot>(), 72);
    assert_eq!(offset_of!(Wrapper, signatures), 0);
    assert_eq!(offset_of!(Wrapper, inner), 0x18);
    assert_eq!(offset_of!(Wrapper, user), 0x20);
    assert_eq!(offset_of!(Wrapper, outer), 0x34);
    assert_eq!(size_of::<Context>(), 48);
    assert_eq!(offset_of!(Context, expires_after), 0);
    assert_eq!(offset_of!(Context, nonce), 0x10);
    assert_eq!(offset_of!(Context, vault), 0x18);
    assert_eq!(size_of::<Result<Address, UserError>>(), 112);
    assert_eq!(align_of::<Result<Address, UserError>>(), 16);
    assert_eq!(size_of::<Account>(), 32);
    assert_eq!(offset_of!(Account, authorized), 0);
    assert_eq!(offset_of!(Account, threshold), 24);
    assert_eq!(size_of::<(Address, Account)>(), 56);
    assert_eq!(offset_of!((Address, Account), 1), 24);
    for (delta, l1, chain, agents, accounts) in [
        (
            0,
            offset_of!(Narrow, l1),
            offset_of!(Narrow, chain),
            offset_of!(Narrow, agents),
            offset_of!(Narrow, accounts),
        ),
        (
            0xb70,
            offset_of!(Wide, l1),
            offset_of!(Wide, chain),
            offset_of!(Wide, agents),
            offset_of!(Wide, accounts),
        ),
    ] {
        assert_eq!(
            (l1, chain, agents, accounts),
            (0x968 + delta, 0xb9a + delta, 0x3b80 + delta, 0x4018 + delta)
        );
    }
}

struct Call {
    inner: usize,
    class: u8,
    chain: Chain,
    outer: Address,
    context: Context,
    rows: usize,
    labels: Vec<u8>,
    seen: usize,
    unwind: bool,
}

thread_local! {
    static CALL: RefCell<Option<Call>> = const { RefCell::new(None) };
}

#[unsafe(no_mangle)]
pub fn signer_class(inner: &Action) -> SignerClass {
    CALL.with_borrow(|call| {
        let call = call.as_ref().unwrap();
        assert_eq!(call.inner, std::ptr::from_ref(inner).addr());
        match call.class {
            0 | 1 => SignerClass::Validator {
                or_listed: call.class == 1,
            },
            2 => SignerClass::Anyone,
            3 => SignerClass::KnownUser,
            4 => SignerClass::Refused,
            _ => panic!("invalid class fixture"),
        }
    })
}

// The class filter must stop these branches before admission.
#[unsafe(no_mangle)]
pub fn listed_search(_: Root, _: &Address) -> Search {
    panic!("unexpected listed lookup")
}
#[unsafe(no_mangle)]
pub fn is_active_signer(_: &EpochStates, _: &Address) -> bool {
    panic!("unexpected validator")
}
#[unsafe(no_mangle)]
pub static MAINNET_LISTED: LazyLock<ListedSet> = LazyLock::new(|| panic!("unexpected listed set"));
#[unsafe(no_mangle)]
pub static OTHER_LISTED: LazyLock<ListedSet> = LazyLock::new(|| panic!("unexpected listed set"));

struct UnwindFixture;

#[unsafe(no_mangle)]
pub fn payload_signer(
    inner: &Action,
    chain: Chain,
    user: Address,
    outer: Address,
    context: &Context,
    row: &SignatureSlot,
) -> Result<Address, UserError> {
    CALL.with_borrow_mut(|call| {
        let c = call.as_mut().unwrap();
        assert_eq!(c.inner, std::ptr::from_ref(inner).addr());
        assert!(chain == c.chain && user == USER && outer == c.outer);
        assert!(context.vault == c.context.vault);
        assert_eq!(context.expires_after, c.context.expires_after);
        assert_eq!(context.nonce, c.context.nonce);
        assert_eq!(std::ptr::from_ref(row).addr(), c.rows + 72 * c.seen);
        let id = c.labels[c.seen];
        assert_eq!(row.0[0], u64::from(id));
        c.seen += 1;
        if c.unwind && c.seen == 2 {
            panic::panic_any(UnwindFixture);
        }
        if matches!(id, 0 | 254) {
            Err(UserError::PayloadError(std::array::from_fn(|i| {
                0x30 + i as u8
            })))
        } else {
            Ok(label(id))
        }
    })
}

fn accounts(mode: &str, present: bool, account: Account) -> Accounts {
    match mode {
        "vec" | "vec_wrap" => {
            let mut queue = VecDeque::with_capacity(4);
            let low = (label(16), Account::default());
            if mode == "vec_wrap" {
                queue.push_front(low)
            } else {
                queue.push_back(low)
            }
            if present {
                queue.push_back((USER, account));
            }
            queue.push_back((label(64), Account::default()));
            assert_eq!(!queue.as_slices().1.is_empty(), mode == "vec_wrap");
            Accounts::Small(queue)
        }
        "btree_empty" => Accounts::Large(BTreeMap::new()),
        "btree_leaf" | "btree_2level" => {
            let mut map = BTreeMap::new();
            if mode == "btree_2level" {
                for id in 1..=15 {
                    map.insert(label(id), Account::default());
                }
            }
            if present {
                map.insert(USER, account);
            } else {
                map.insert(label(64), Account::default());
            }
            Accounts::Large(map)
        }
        _ => panic!("bad mode"),
    }
}

fn labels(field: &str) -> Vec<u8> {
    field
        .split(',')
        .filter(|x| !x.is_empty())
        .map(|x| x.parse().unwrap())
        .collect()
}

type Gate<const N: usize> = fn(
    &mut Wrapper,
    &Exchange<N>,
    Option<Address>,
    u64,
    Option<u64>,
    Address,
) -> Result<Address, UserError>;

fn case<const N: usize>(gate: Gate<N>, line: &str, unwind: bool) {
    let f: Vec<_> = line.split('\t').collect();
    let [
        id,
        tag,
        class,
        signers,
        threshold,
        outer_id,
        flip,
        present,
        mode,
        l1,
        kind,
        alias,
        owner,
        authorized,
        deep,
        chain,
        nonce,
        vault,
        expiry,
        status,
        calls,
    ] = f[..]
    else {
        panic!("bad fixture")
    };
    let outer = label(outer_id.parse().unwrap());
    let mut authenticated = outer;
    if flip != "-1" {
        authenticated.0[flip.parse::<usize>().unwrap()] ^= 1;
    }
    let mut account = Account {
        threshold: threshold.parse().unwrap(),
        authorized: labels(authorized).into_iter().map(label).collect(),
    };
    if deep == "1" {
        // Grow a real split tree with labels disjoint from every query.
        account.authorized.extend((240..=247).map(label));
    }
    let chain = if chain == "mainnet" {
        Chain::Mainnet
    } else {
        Chain::Testnet
    };
    let mut state = Exchange {
        unknown_0: [0; 0x3f0 / 8],
        second: Default::default(),
        gap: [0; N],
        unknown_1: [0; 0x7c0 - 0x438],
        rows: vec![],
        unknown_2: [0; 0x968 - 0x7d8],
        l1: Default::default(),
        unknown_l1: [0; 0xb9a - 0x9b0],
        chain,
        unknown_3: [0; 0x3b80 - 0xb9b],
        agents: Default::default(),
        unknown_4: [0; 0x3f08 - 0x3bc8],
        epochs: EpochStates([0; 12]),
        unknown_5: [0; 0x4018 - 0x3f68],
        accounts: accounts(mode, present == "1", account),
    };
    if kind != "empty" {
        state
            .l1
            .insert(if l1 == "1" { outer } else { label(12) }, UserEntry([0; 8]));
    }
    if kind == "hashset" {
        state.l1.insert(label(13), UserEntry([0; 8]));
    }
    if alias == "1" {
        state.agents.insert(outer, label(owner.parse().unwrap()));
    }
    let rows = labels(signers);
    let mut wrapper = Wrapper {
        signatures: rows
            .iter()
            .map(|&n| {
                let mut slot = SignatureSlot([0; 9]);
                slot.0[0] = u64::from(n);
                slot
            })
            .collect(),
        inner: Box::new(Action {
            tag: tag.parse().unwrap(),
            high: 0,
            rest: [0; 38],
        }),
        user: USER,
        outer,
        chain_id: [0; 32],
    };
    let vault = (vault == "1").then_some(label(3));
    let nonce = nonce.parse().unwrap();
    let expires_after = (expiry != "-").then(|| expiry.parse().unwrap());
    CALL.set(Some(Call {
        inner: std::ptr::from_ref(&*wrapper.inner).addr(),
        class: class.parse().unwrap(),
        chain,
        outer,
        context: Context {
            vault,
            nonce,
            expires_after,
        },
        rows: wrapper.signatures.as_ptr().addr(),
        labels: rows,
        seen: 0,
        unwind,
    }));
    let answer = panic::catch_unwind(AssertUnwindSafe(|| {
        gate(
            &mut wrapper,
            &state,
            vault,
            nonce,
            expires_after,
            authenticated,
        )
    }));
    let seen = CALL.take().unwrap().seen;
    if unwind {
        assert!(matches!(answer,Err(e) if e.is::<UnwindFixture>()));
        assert_eq!(seen, 2);
        return;
    }
    use UserError::*;
    let observed = match answer.unwrap() {
        Ok(user) => {
            assert!(user == USER);
            0x1a2
        }
        Err(UnknownUser(value)) => {
            assert!(value == outer);
            0x5b
        }
        Err(PayloadError(data)) => {
            assert!(data.iter().enumerate().all(|(i, b)| *b == 0x30 + i as u8));
            0x7e
        }
        Err(TooLong(p)) => {
            assert!(std::ptr::eq(p, &wrapper));
            0x158
        }
        Err(Unsupported) => 0x121,
        Err(NoAccount) => 0x123,
        Err(Threshold) => 0x125,
        Err(BadOuter) => 0x12b,
        Err(NotL1) => 0x12c,
        Err(BadInner) => 0x12d,
        _ => panic!("{id} unexpected variant"),
    };
    assert_eq!(observed, status.parse::<i32>().unwrap(), "{id} status");
    assert_eq!(seen, calls.parse::<usize>().unwrap(), "{id} call count");
    assert!(wrapper.user == USER && wrapper.outer == outer);
}

fn main() {
    layout();
    let data = std::fs::read_to_string("cases.tsv").unwrap();
    assert_eq!(data.lines().count(), 138);
    let hook = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        if !info.payload().is::<UnwindFixture>() {
            hook(info)
        }
    }));
    for line in data.lines() {
        case(precheck_narrow, line, false);
        case(precheck_wide, line, false);
    }
    let line = data.lines().find(|l| l.ends_with("\t418\t2")).unwrap();
    case(precheck_narrow, line, true);
    case(precheck_wide, line, true);
    println!("PASS 138 reference cases x 2 layouts and 2 synthetic unwind resumes");
}
