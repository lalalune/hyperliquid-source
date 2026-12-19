use super::*;
use std::mem::offset_of;
use std::sync::atomic::AtomicUsize;

struct Case(Registry, risk::SpotClearinghouse, Meta, AtomicUsize);

impl Case {
    fn new(indices: Vec<usize>) -> Self {
        let registry = Registry {
            deployed: IndexMap::new(),
            gap: [0; 0x1b8 - size_of::<IndexMap<usize, usize>>()],
            allowed: BTreeSet::from([0]),
        };
        let balance = risk::TokenBalance {
            total_wei: u64::MAX,
            ..Default::default()
        };
        let state = risk::SpotUserState {
            balances: risk::Map::Small([(0, balance)].into()),
            ..Default::default()
        };
        let house = risk::SpotClearinghouse {
            head: [0; 2],
            meta: risk::SpotMeta { spot_infos: vec![] },
            mid: [0; 0x370 - 0x28],
            user_states: IndexMap::from([(risk::system_user(0), state)]),
        };
        let meta = Meta {
            pairs: vec![[1, 7, 2, 3]],
            tokens: vec![Token {
                prefix: [0; 80],
                pairs: indices,
                rest: [0; 240],
            }],
        };
        Self(registry, house, meta, AtomicUsize::new(7))
    }

    fn context(&self) -> Context<'_> {
        Context(&self.0, &self.1, &self.2, &self.3)
    }

    fn check(&self) -> Reply {
        validate(&self.context(), Input(0, "test".into()))
    }
}

#[test]
fn observed_layout() {
    assert_eq!(size_of::<Input>(), 32);
    assert_eq!(offset_of!(Input, 1), 8);
    assert_eq!(offset_of!(Registry, allowed), 0x1b8);
    assert_eq!(offset_of!(Token, pairs), 80);
    assert_eq!(size_of::<Token>(), 344);
    assert_eq!(size_of::<Reply>(), 240);
}

#[test]
fn first_failure_and_both_map_paths() {
    let mut c = Case::new(vec![1]);
    c.2.tokens.clear();
    c.1.user_states.clear();
    for i in 0..20 {
        add(&mut c.0, i, i);
        assert!(matches!(
            c.check(),
            Err(Failure::Message("outcome token already deployed"))
        ));
    }
    c.0.allowed.remove(&0);
    assert!(matches!(
        c.check(),
        Err(Failure::Message("token is not outcome token"))
    ));
    c.0.allowed.extend(0..50);
    c.0.deployed.shift_remove(&0);
    assert!(matches!(
        c.check(),
        Err(Failure::Message("token is not valid"))
    ));
}

#[test]
fn balance_boundary() {
    let mut c = Case::new(vec![]);
    for (total, hold, ok) in [
        (u64::MAX - 1, 0, false),
        (u64::MAX, 1, false),
        (u64::MAX, 0, true),
    ] {
        let balance = risk::TokenBalance {
            total_wei: total,
            hold_wei: hold,
            entry_ntl: 42,
        };
        c.1.user_states[0].balances = risk::Map::Large([(0, balance)].into());
        assert_eq!(c.check().is_ok(), ok);
    }
}

#[test]
fn zero_or_one_pair_and_quote() {
    for indices in [vec![], vec![0]] {
        let c = Case::new(indices);
        let (name, token) = c.check().ok().unwrap();
        assert_eq!((name.as_str(), token), ("test", 0));
    }
    let mut c = Case::new(vec![0]);
    c.3 = AtomicUsize::new(1);
    assert!(matches!(c.check(), Err(Failure::WrongPair)));
    assert!(matches!(
        Case::new(vec![usize::MAX, 1]).check(),
        Err(Failure::WrongPair)
    ));
}

#[test]
fn both_calls_preserve_order() {
    let c = Case::new(vec![0]);
    let [a, b] = both(
        &c.context(),
        [Input(2, String::new()), Input(0, "other".into())],
    );
    assert!(matches!(
        a,
        Err(Failure::Message("token is not outcome token"))
    ));
    assert!(matches!(b,Ok((s,0)) if s=="other"));
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn singleton_at_end() {
    let _ = Case::new(vec![1]).check();
}

#[test]
#[should_panic(expected = "unwrap")]
fn token_at_end() {
    let mut c = Case::new(vec![]);
    c.2.tokens.clear();
    let _ = c.check();
}
