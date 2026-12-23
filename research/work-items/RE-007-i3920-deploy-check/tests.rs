// SPDX-License-Identifier: MIT
//! Tests use only synthetic Rust inputs. See the address table in README.md.
use super::*;
use Deployer::{Absent, Present};
use std::mem::{offset_of, size_of};

const OWNER: User = User([0x51; 20]);
static EMPTY: Perp = Perp {
    assets: Vec::new(),
    rest: [0; 7],
    pdi: 0,
};
fn empty() -> Meta {
    Meta {
        before_tokens: [0; 3],
        tokens: vec![],
        pre_ids: [0; 71],
        ids: Map::new(),
        before_names: [0; 4],
        reservations: Map::new(),
        before_flags: [0; 18],
        allow_duplicates: false,
    }
}
fn req(name: &str, sz: u8, wei: u8) -> Request<'static> {
    Request {
        spec: Spec {
            name: name.to_owned(),
            sz_decimals: sz,
            wei_decimals: wei,
        },
        perp: &EMPTY,
        gas_wei: 0x1122_3344_5566_7788,
        gas_token: 9,
        full_name: None,
        fee_share: 0,
        time: Time([17, 19, 21]),
        deployer: Absent,
    }
}
fn boot() -> Meta {
    let mut m = empty();
    assert_eq!(register(&mut m, req("USDC", 8, 8)).unwrap(), 0);
    assert_eq!(register(&mut m, req("PURR", 5, 10)).unwrap(), 1);
    m
}
fn rejected(m: &mut Meta, r: Request<'_>, expected: &str) {
    let old = (m.tokens.len(), m.ids.clone(), m.reservations.clone());
    match register(m, r) {
        Err(L1Err::Static(text)) => assert_eq!(text, expected),
        v => panic!("{v:?}"),
    }
    assert_eq!(old, (m.tokens.len(), m.ids.clone(), m.reservations.clone()));
}

#[test]
fn caller_and_record_layout() {
    assert_eq!(size_of::<Request>(), 0x78);
    assert_eq!(size_of::<Deployer>(), 21);
    assert_eq!((Absent.tag(), Present(OWNER).tag()), (0, 1));
    assert_eq!(size_of::<User>(), 20);
    assert_eq!(size_of::<Time>(), 12);
    assert_eq!(size_of::<Spec>(), 32);
    assert_eq!(size_of::<(String, u64)>(), 32);
    assert_eq!(offset_of!(Perp, pdi), 0x50);
    assert_eq!(size_of::<Result<usize, L1Err>>(), 112);
    assert_eq!(size_of::<TokenInfo>(), 344);
    macro_rules! layout{($t:ty, $($field:ident => $off:expr),+)=>{$(assert_eq!(offset_of!($t,$field),$off,stringify!($field));)+}}
    layout!(Spec,name=>0,sz_decimals=>0x18,wei_decimals=>0x19);
    layout!(Request,spec=>0,perp=>0x20,gas_wei=>0x28,gas_token=>0x30,full_name=>0x38,
        fee_share=>0x48,time=>0x50,deployer=>0x5c);
    layout!(Meta,tokens=>0x18,ids=>0x268,reservations=>0x2a8,allow_duplicates=>0x358);
    layout!(TokenInfo,spec=>0x30,spots=>0x50,full_name=>0x68,annotation=>0x80,
        deploy_gas_wei=>0xf0,deploy_gas_token=>0xf8,non_circulating_users=>0x100,
        deployer_trading_fee_share=>0x118,deploy_time=>0x120,evm_contract=>0x12c,deployer=>0x142);
}

#[test]
fn lengths_count_utf8_bytes_and_precede_fee() {
    let mut m = boot();
    let text = "é".repeat(25);
    for name in ["", &"a".repeat(51), &format!("{text}x")] {
        let mut r = req("TOK", 0, 5);
        r.full_name = Some(name);
        r.fee_share = 100_001;
        rejected(
            &mut m,
            r,
            "token full name must be between 1 and 50 characters long",
        );
    }
    let mut r = req("TOK", 6, 1);
    r.fee_share = 100_001;
    rejected(
        &mut m,
        r,
        "deployer trading fee share cannot be more than 100%",
    );
    for (name, full) in [("ONE", "x"), ("FIFTY", text.as_str())] {
        let mut r = req(name, 5, 10);
        r.fee_share = 100_000;
        r.full_name = Some(full);
        let i = register(&mut m, r).unwrap();
        let t = &m.tokens[i];
        assert_eq!(t.deployer_trading_fee_share, 100_000);
        assert_eq!(t.full_name.as_deref(), Some(full));
        assert_ne!(t.full_name.as_ref().unwrap().as_ptr(), full.as_ptr());
    }
}

#[test]
fn perp_asset_match_precedes_decimals() {
    let perp = Perp {
        pdi: 8,
        assets: vec![("A".into(), 0), ("BTC".into(), 7)],
        rest: [0; 7],
    };
    assert_eq!(asset_by_name("BTC", &perp).unwrap(), 80_001);
    assert!(matches!(asset_by_name("btc",&perp),Err(L1Err::UnknownAssetName(s)) if s=="btc"));
    let mut m = boot();
    let mut r = req("BTC", 6, 6);
    r.perp = &perp;
    rejected(&mut m, r, "cannot use name of existing perp asset");
    let mut r = req("btc", 5, 255);
    r.perp = &perp;
    assert_eq!(register(&mut m, r).unwrap(), 2);
}

#[test]
fn lookup_overflow_unwinds_before_mutation() {
    let mut m = boot();
    let mut perp = Perp {
        pdi: usize::MAX,
        assets: vec![],
        rest: [0; 7],
    };
    assert!(asset_by_name("BTC", &perp).is_err());
    perp.assets.push(("BTC".into(), 1));
    let mut r = req("BTC", 0, 5);
    r.perp = &perp;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| register(&mut m, r)));
    assert!(result.is_err());
    assert_eq!((m.tokens.len(), m.ids.len()), (2, 2));
}

#[test]
fn exact_bootstrap_and_decimal_limits() {
    let mut m = empty();
    for r in [
        req("USDC", 8, 7),
        req("USDC", 7, 8),
        req("USDX", 8, 8),
        req("USDC!", 8, 8),
    ] {
        rejected(&mut m, r, "unexpected first token");
    }
    assert_eq!(register(&mut m, req("USDC", 8, 8)).unwrap(), 0);
    for sz in [6, 255] {
        rejected(&mut m, req("X", sz, 0), "szDecimals too large");
    }
    for sz in [0, 5] {
        rejected(
            &mut m,
            req("PURR", sz, sz + 4),
            "weiDecimals must be at least szDecimals + 5",
        );
    }
    for name in ["purr", "PUR", "PURRx"] {
        rejected(&mut m, req(name, 0, 5), "unexpected second token");
    }
    assert_eq!(register(&mut m, req("PURR", 0, 5)).unwrap(), 1);
    assert_eq!(register(&mut m, req("X", 5, 10)).unwrap(), 2);
}

#[test]
fn hype_uses_exact_name_and_no_deployer() {
    let mut m = boot();
    let mut r = req("HYPE", 5, 10);
    r.deployer = Present(OWNER);
    rejected(&mut m, r, "unexpected deployer");
    assert_eq!(register(&mut m, req("HYPE", 5, 10)).unwrap(), 2);
    for name in [
        "", "H", "HY", "hype", "USDX", "PURRx", "USDCx", "xHL", "xHYP",
    ] {
        let mut r = req(name, 0, 5);
        r.deployer = Present(OWNER);
        register(&mut m, r).unwrap();
    }
}

#[test]
fn canonical_names_require_all_twenty_owner_bytes() {
    for name in [
        "USDC", "PURR", "USDT", "USDH", "USD", "HL", "HLx", "HYP", "HYPER", "HYPé",
    ] {
        let mut m = boot();
        m.allow_duplicates = true;
        let attempt = |user| {
            let mut r = req(name, 0, 5);
            r.deployer = user;
            r
        };
        rejected(&mut m, attempt(Present(OWNER)), "cannot use canonical name");
        m.reservations.insert(name.to_owned(), OWNER);
        rejected(&mut m, attempt(Absent), "cannot use canonical name");
        for i in [0, 15, 16, 19] {
            let mut wrong = OWNER;
            wrong.0[i] ^= 1;
            rejected(&mut m, attempt(Present(wrong)), "cannot use canonical name");
        }
        assert_eq!(register(&mut m, attempt(Present(OWNER))).unwrap(), 2);
        assert!(m.reservations.is_empty());
    }
}

#[test]
fn duplicate_bypass_does_not_bypass_id_check() {
    let mut m = boot();
    let mut r = req("PURR", 0, 5);
    r.deployer = Present(OWNER);
    m.reservations.insert("PURR".to_owned(), OWNER);
    rejected(&mut m, r, "duplicate token names not currently allowed");
    m.allow_duplicates = true;
    let mut r = req("PURR", 0, 5);
    r.deployer = Present(OWNER);
    let bytes = digest_pair(&(&r.spec, 2));
    m.ids.insert(bytes[..16].try_into().unwrap(), 77);
    rejected(&mut m, r, "token_id already exists");
    let mut r = req("PURR", 1, 6);
    r.deployer = Present(OWNER);
    assert_eq!(register(&mut m, r).unwrap(), 2);
    assert!(m.reservations.is_empty());
}

#[test]
fn first_sixteen_digest_bytes_and_new_record() {
    // RE-005-node115-token-id-derivation/corpus.tsv anchor-000.
    let vector = req("X", 6, 8);
    assert_eq!(
        &digest_pair(&(&vector.spec, 0))[..16],
        &[
            0x90, 0x58, 0xf4, 0x58, 0x6f, 0x45, 0x7c, 0x79, 0x3b, 0x70, 0xc2, 0x87, 0x1d, 0x15,
            0xc2, 0xd5
        ]
    );
    let mut m = boot();
    let mut r = req("X", 2, 7);
    r.deployer = Present(OWNER);
    r.fee_share = 34;
    let bytes = digest_pair(&(&r.spec, 2));
    let id: [u8; 16] = bytes[..16].try_into().unwrap();
    let tail: [u8; 16] = bytes[16..].try_into().unwrap();
    m.reservations.insert("X".to_owned(), OWNER);
    let idx = register(&mut m, r).unwrap();
    assert_eq!(m.ids.get(&id), Some(&idx));
    assert_eq!(m.ids.get(&tail), None);
    assert!(m.reservations.is_empty());
    let t = &m.tokens[idx];
    assert_eq!(t.deployer.as_user(), Some(OWNER));
    assert_eq!(t.spec.name, "X");
    assert_eq!((t.spec.sz_decimals, t.spec.wei_decimals), (2, 7));
    assert_eq!(
        (t.deploy_gas_wei, t.deploy_gas_token),
        (0x1122_3344_5566_7788, 9)
    );
    assert_eq!(t.deploy_time.0, [17, 19, 21]);
    assert_eq!(t.deployer_trading_fee_share, 34);
    assert!(t.spots.is_empty() && t.non_circulating_users.is_empty());
    assert!(t.full_name.is_none() && t.seeded_usdc.is_none() && t.frozen_users.is_none());
    assert!(t.evm_contract.is_none() && t.annotation.is_none());
}

#[test]
fn id_map_promotion_and_name_map_demotion() {
    let mut m = boot();
    for i in 2..64 {
        register(&mut m, req(&i.to_string(), 0, 5)).unwrap();
    }
    assert!(!m.ids.is_large());
    for i in 0..65 {
        m.reservations.insert(format!("T{i}"), OWNER);
    }
    assert!(m.reservations.is_large());
    for i in 0..33 {
        register(&mut m, req(&format!("T{i}"), 0, 5)).unwrap();
    }
    assert!(m.ids.is_large() && m.reservations.is_large());
    assert_eq!(m.reservations.len(), 32);
    register(&mut m, req("T33", 0, 5)).unwrap();
    assert_eq!(m.reservations.len(), 31);
    assert!(!m.reservations.is_large());
}

#[test]
fn last_admitted_index_and_gate_order() {
    let mut m = boot();
    m.tokens.resize_with(99_998, || TokenInfo {
        deployer: Absent,
        spec: req("", 0, 5).spec,
        spots: vec![],
        deploy_time: Time([0; 3]),
        deploy_gas_wei: 0,
        deploy_gas_token: 0,
        evm_contract: None,
        full_name: None,
        seeded_usdc: None,
        non_circulating_users: BTreeSet::new(),
        deployer_trading_fee_share: 0,
        frozen_users: None,
        annotation: None,
    });
    assert_eq!(register(&mut m, req("LAST", 0, 5)).unwrap(), 99_998);
    rejected(
        &mut m,
        req("LAST", 0, 5),
        "duplicate token names not currently allowed",
    );
    rejected(&mut m, req("NEXT", 0, 5), "too many tokens");
}
