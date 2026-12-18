#![allow(dead_code, non_snake_case)]
use serde::{
    __private229::de::{Content, ContentDeserializer},
    Deserialize,
};
use std::hint::black_box;
#[derive(Deserialize)]
struct Token(usize);
#[derive(Deserialize)]
struct DecimalString(String);
#[derive(Deserialize)]
struct Unvalidated<T>(T);
#[derive(Deserialize)]
struct Address([u8; 20]);
#[derive(Deserialize)]
enum Operation {
    Borrow,
    Supply,
    Repay,
    Withdraw,
}
#[derive(Deserialize)]
struct BoleAction {
    operation: Operation,
    token: Unvalidated<Token>,
    amount: Option<DecimalString>,
}
#[derive(Deserialize)]
struct Curve {
    min_rate: String,
    max_rate: String,
    kink_rate: String,
    kink_utilization: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
enum SetBole {
    e(bool),
    r {
        t: Unvalidated<Token>,
        l: Option<DecimalString>,
        y: Option<Curve>,
        b: Option<u64>,
        s: Option<u64>,
        ub: Option<u64>,
        us: Option<u64>,
        Mp: Option<DecimalString>,
        mp: Option<DecimalString>,
    },
    b(Option<DecimalString>),
    btp {
        t: Unvalidated<Token>,
        p: Option<DecimalString>,
        P: Option<DecimalString>,
        c: Option<u64>,
    },
    P(bool),
    Ps(bool),
    mu(bool),
    f(Unvalidated<String>),
    t {
        u: Address,
        a: BoleAction,
    },
    dp(bool),
    du(bool),
    pmv(Unvalidated<usize>),
    pma(Unvalidated<usize>),
    pmu(Unvalidated<u64>),
    rl {
        pmdl: Option<u64>,
        pmln: Option<u64>,
        pmbm: Option<u32>,
        ubgln: Option<u64>,
        ubglm: Option<u32>,
        ubuln: Option<u64>,
        ubulm: Option<u32>,
    },
    mbs(Unvalidated<usize>),
    adl {
        t: Unvalidated<Token>,
        w: u64,
    },
    ri {
        t: Unvalidated<Token>,
        s: bool,
    },
}
fn main() {
    gas::probe();
    let _ = black_box(SetBole::deserialize(ContentDeserializer::<
        rmp_serde::decode::Error,
    >::new(black_box(Content::Unit))));
    let _ = black_box(SetBole::deserialize(
        ContentDeserializer::<serde_json::Error>::new(black_box(Content::Unit)),
    ));
}

#[test]
fn tags() {
    check_tags(|x| SetBole::deserialize(ContentDeserializer::<rmp_serde::decode::Error>::new(x)));
    check_tags(|x| SetBole::deserialize(ContentDeserializer::<serde_json::Error>::new(x)));
}
#[cfg(test)]
fn check_tags<E>(decode: impl Fn(Content) -> Result<SetBole, E>) {
    use Content::*;

    for tag in ["e", "P", "Ps", "mu", "dp", "du"] {
        for on in [true, false] {
            assert!(decode(Map(vec![(Str(tag), Bool(on))])).is_ok());
        }
        assert!(decode(Map(vec![(Str(tag), U64(1))])).is_err());
    }
    for tag in ["pmv", "pma", "pmu", "mbs"] {
        assert!(decode(Map(vec![(Str(tag), U64(u64::MAX))])).is_ok());
        assert!(decode(Map(vec![(Str(tag), I64(-1))])).is_err());
    }
    for tag in [
        "e", "r", "b", "btp", "P", "Ps", "mu", "f", "t", "dp", "du", "pmv", "pma", "pmu", "rl",
        "mbs", "adl", "ri", "z",
    ] {
        assert!(decode(Str(tag)).is_err());
    }
    assert!(matches!(
        decode(Map(vec![(Str("rl"), Map(vec![]))])),
        Ok(SetBole::rl { .. })
    ));
    assert!(decode(Map(vec![(Str("rl"), Map(vec![(Str("bad"), Unit)]))])).is_err());
}

mod gas {
    use serde::{
        __private229::de::{Content, ContentDeserializer},
        Deserialize,
    };
    use std::{hint::black_box, num::NonZeroU64};

    #[derive(Deserialize)]
    struct Unvalidated<T>(T);
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct GasAuctionChangeParams {
        d: Option<Unvalidated<NonZeroU64>>,
        s: Option<Unvalidated<u64>>,
        i: Option<Unvalidated<NonZeroU64>>,
        m: Unvalidated<u64>,
    }
    #[derive(Deserialize)]
    enum GasAuctionChange {
        D,
        E(GasAuctionChangeParams),
    }

    pub fn probe() {
        let _ = black_box(GasAuctionChange::deserialize(ContentDeserializer::<
            rmp_serde::decode::Error,
        >::new(black_box(
            Content::Unit,
        ))));
        let _ = black_box(GasAuctionChange::deserialize(ContentDeserializer::<
            serde_json::Error,
        >::new(black_box(
            Content::Unit,
        ))));
    }

    #[cfg(test)]
    fn check_tags<E>(decode: impl Fn(Content) -> Result<GasAuctionChange, E>) {
        use Content::*;
        use GasAuctionChange::*;
        assert!(matches!(decode(Str("D")), Ok(D)));
        assert!(matches!(decode(Map(vec![(Str("D"), Unit)])), Ok(D)));
        assert!(matches!(decode(Map(vec![(Str("D"), Map(vec![]))])), Ok(D)));
        assert!(decode(Map(vec![(Str("D"), U64(0))])).is_err());
        assert!(decode(Str("E")).is_err());
        assert!(decode(Str("F")).is_err());
        assert!(decode(Map(vec![(Str("E"), Map(vec![]))])).is_err());
        assert!(matches!(
            decode(Map(vec![(Str("E"), Map(vec![(Str("m"), U64(u64::MAX))]))])),
            Ok(E(GasAuctionChangeParams {
                m: Unvalidated(u64::MAX),
                ..
            }))
        ));
        for key in ["d", "i", "bad", "m"] {
            assert!(
                decode(Map(vec![(
                    Str("E"),
                    Map(vec![(Str("m"), U64(1)), (Str(key), U64(0))])
                )]))
                .is_err()
            );
        }
    }

    #[test]
    fn tags() {
        check_tags(|x| {
            GasAuctionChange::deserialize(ContentDeserializer::<rmp_serde::decode::Error>::new(x))
        });
        check_tags(|x| {
            GasAuctionChange::deserialize(ContentDeserializer::<serde_json::Error>::new(x))
        });
    }
}
