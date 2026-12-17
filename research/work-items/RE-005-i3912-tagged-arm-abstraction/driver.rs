//! RE-005 / #3912: independently authored clean-room Rust reconstruction of node #115
//! action-wire serializers (batch 5: AgentSetAbstraction arm and its account-abstraction unit-enum field) of the internally tagged rmp `Action::serialize`
//! (0x36b1600). Each arm struct is serialized through
//! `serde::__private::ser::TaggedSerializer<&mut rmp_serde::Serializer<..>>`.
#![forbid(unsafe_code)]

use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Stand-in arm payloads for the Filler* variants; no wire-schema claim.
#[derive(Serialize, Default)]
pub struct Filler0 { pub f0: u64, pub f1: String }

#[derive(Serialize, Default)]
pub struct Filler1 { pub f0: bool, pub f1: Option<u64>, pub f2: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler2 { pub f0: i64, pub f1: u8, pub f2: Vec<String>, pub f3: u16 }

#[derive(Serialize, Default)]
pub struct Filler3 { pub f0: u16, pub f1: u64, pub f2: String, pub f3: u32, pub f4: bool }

#[derive(Serialize, Default)]
pub struct Filler4 { pub f0: u32, pub f1: bool }

#[derive(Serialize, Default)]
pub struct Filler5 { pub f0: Vec<u64>, pub f1: i64, pub f2: u8 }

#[derive(Serialize, Default)]
pub struct Filler6 { pub f0: Vec<String>, pub f1: u16, pub f2: u64, pub f3: String }

#[derive(Serialize, Default)]
pub struct Filler7 { pub f0: String, pub f1: u32, pub f2: bool, pub f3: Option<u64>, pub f4: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler8 { pub f0: Option<u64>, pub f1: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler9 { pub f0: u8, pub f1: Vec<String>, pub f2: u16 }

#[derive(Serialize, Default)]
pub struct Filler10 { pub f0: u64, pub f1: String, pub f2: u32, pub f3: bool }

#[derive(Serialize, Default)]
pub struct Filler11 { pub f0: bool, pub f1: Option<u64>, pub f2: Vec<u64>, pub f3: i64, pub f4: u8 }

#[derive(Serialize, Default)]
pub struct Filler12 { pub f0: i64, pub f1: u8 }

#[derive(Serialize, Default)]
pub struct Filler13 { pub f0: u16, pub f1: u64, pub f2: String }

#[derive(Serialize, Default)]
pub struct Filler14 { pub f0: u32, pub f1: bool, pub f2: Option<u64>, pub f3: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler15 { pub f0: Vec<u64>, pub f1: i64, pub f2: u8, pub f3: Vec<String>, pub f4: u16 }

#[derive(Serialize, Default)]
pub struct Filler16 { pub f0: Vec<String>, pub f1: u16 }

#[derive(Serialize, Default)]
pub struct Filler17 { pub f0: String, pub f1: u32, pub f2: bool }

#[derive(Serialize, Default)]
pub struct Filler18 { pub f0: Option<u64>, pub f1: Vec<u64>, pub f2: i64, pub f3: u8 }

#[derive(Serialize, Default)]
pub struct Filler19 { pub f0: u8, pub f1: Vec<String>, pub f2: u16, pub f3: u64, pub f4: String }

#[derive(Serialize, Default)]
pub struct Filler20 { pub f0: u64, pub f1: String }

#[derive(Serialize, Default)]
pub struct Filler21 { pub f0: bool, pub f1: Option<u64>, pub f2: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler22 { pub f0: i64, pub f1: u8, pub f2: Vec<String>, pub f3: u16 }

#[derive(Serialize, Default)]
pub struct Filler23 { pub f0: u16, pub f1: u64, pub f2: String, pub f3: u32, pub f4: bool }

#[derive(Serialize, Default)]
pub struct Filler24 { pub f0: u32, pub f1: bool }

#[derive(Serialize, Default)]
pub struct Filler25 { pub f0: Vec<u64>, pub f1: i64, pub f2: u8 }

#[derive(Serialize, Default)]
pub struct Filler26 { pub f0: Vec<String>, pub f1: u16, pub f2: u64, pub f3: String }

#[derive(Serialize, Default)]
pub struct Filler27 { pub f0: String, pub f1: u32, pub f2: bool, pub f3: Option<u64>, pub f4: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler28 { pub f0: Option<u64>, pub f1: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler29 { pub f0: u8, pub f1: Vec<String>, pub f2: u16 }

#[derive(Serialize, Default)]
pub struct Filler30 { pub f0: u64, pub f1: String, pub f2: u32, pub f3: bool }

#[derive(Serialize, Default)]
pub struct Filler31 { pub f0: bool, pub f1: Option<u64>, pub f2: Vec<u64>, pub f3: i64, pub f4: u8 }

#[derive(Serialize, Default)]
pub struct Filler32 { pub f0: i64, pub f1: u8 }

#[derive(Serialize, Default)]
pub struct Filler33 { pub f0: u16, pub f1: u64, pub f2: String }

#[derive(Serialize, Default)]
pub struct Filler34 { pub f0: u32, pub f1: bool, pub f2: Option<u64>, pub f3: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler35 { pub f0: Vec<u64>, pub f1: i64, pub f2: u8, pub f3: Vec<String>, pub f4: u16 }

#[derive(Serialize, Default)]
pub struct Filler36 { pub f0: Vec<String>, pub f1: u16 }

#[derive(Serialize, Default)]
pub struct Filler37 { pub f0: String, pub f1: u32, pub f2: bool }

#[derive(Serialize, Default)]
pub struct Filler38 { pub f0: Option<u64>, pub f1: Vec<u64>, pub f2: i64, pub f3: u8 }

#[derive(Serialize, Default)]
pub struct Filler39 { pub f0: u8, pub f1: Vec<String>, pub f2: u16, pub f3: u64, pub f4: String }

/// Stand-in users of the rmp length writers outside the Action module; also holds the
/// abstraction enum (node #115 places its serializer 0x3c29fe0 away from both callers).
pub mod lens {
    pub fn put_lens(v: &mut Vec<u8>, n: u32) {
        let mut w = &mut *v;
        rmp::encode::write_map_len(&mut w, n).unwrap();
        rmp::encode::write_array_len(&mut w, n).unwrap();
    }
    use serde::Serialize;
    /// Account abstraction mode (unit variants serialized as one-letter strings; variant names are stand-ins).
    #[derive(Serialize, Clone, Copy, Debug, Default)]
    pub enum Abstraction {
        #[default]
        #[serde(rename = "e")]
        E,
        #[serde(rename = "i")]
        I,
        #[serde(rename = "z")]
        Z,
        #[serde(rename = "u")]
        U,
        #[serde(rename = "p")]
        P,
    }
}

/// Arm payload structs (own module: node #115 places these serializers away from 0x36b1600).
pub mod arms {
    use super::*;

    #[derive(Serialize, Default)]
    pub struct ScheduleCancelAction {
        #[serde(skip_serializing_if = "Option::is_none")]
        pub time: Option<u64>,
    }

    #[derive(Serialize, Default)]
    pub struct ReassessFeesAction {}

    #[derive(Serialize, Default)]
    pub struct CDeposit2Action {
        pub wei: u64,
    }

    #[derive(Serialize, Default)]
    pub struct SetReferrerAction {
        pub code: String,
    }

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct SetDisplayNameAction {
        pub display_name: String,
    }

    #[derive(Serialize, Default)]
    pub struct RegisterReferrerAction {
        pub code: String,
    }

    #[derive(Serialize, Default)]
    pub struct CreateSubAccountAction {
        pub name: String,
    }



    #[derive(Serialize, Default)]
    pub struct AgentSetAbstractionAction {
        pub abstraction: super::lens::Abstraction,
    }

    #[derive(Serialize, Default)]
    pub struct ReserveRequestWeightAction {
        pub weight: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub destination: Option<ethers_core::types::H160>,
    }

    #[derive(Serialize, Default)]
    pub struct OrderStandIn {
        pub a: u32,
        pub b: bool,
        pub p: String,
        pub s: String,
        pub r: bool,
    }

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub enum Grouping {
        #[default]
        Na,
        NormalTpsl,
        PositionTpsl,
        #[serde(rename = "p")]
        P(u32),
    }

}

/// Internally tagged action enum (own module).
pub mod action {
    use super::arms::*;
    use super::*;

    // ValidatorL1Stream and Order arm payloads live with `Action` (node #115 places their serializers 0x36ab7f0/0x36adf90 next to
    // 0x36b1600, i.e. in the same codegen unit). Order/builder element types are stand-ins.
    #[derive(Serialize, Default)]
    pub struct BuilderStandIn {
        pub b: String,
        pub f: u64,
        pub x: [u64; 3],
    }

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct ValidatorL1StreamAction {
        pub risk_free_rate: String,
    }

    #[derive(Serialize, Default)]
    pub struct OrderAction {
        pub orders: Vec<OrderStandIn>,
        pub grouping: Grouping,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub builder: Option<BuilderStandIn>,
    }

    // Filler* stand-in variants (defined in `arms`): node #115 Action has 92 variants
    // (0x36b1600 is 10,621 B). They keep both modules their own codegen units. No wire-schema claim.
    #[derive(Serialize)]
    #[serde(tag = "type", rename_all = "camelCase")]
    pub enum Action {
        ScheduleCancel(ScheduleCancelAction),
        ReassessFees(ReassessFeesAction),
        CDeposit2(CDeposit2Action),
        SetReferrer(SetReferrerAction),
        SetDisplayName(SetDisplayNameAction),
        RegisterReferrer(RegisterReferrerAction),
        CreateSubAccount(CreateSubAccountAction),
        ValidatorL1Stream(ValidatorL1StreamAction),
        ReserveRequestWeight(ReserveRequestWeightAction),
        AgentSetAbstraction(AgentSetAbstractionAction),
        Order(OrderAction),
        Filler0(Filler0),
        Filler1(Filler1),
        Filler2(Filler2),
        Filler3(Filler3),
        Filler4(Filler4),
        Filler5(Filler5),
        Filler6(Filler6),
        Filler7(Filler7),
        Filler8(Filler8),
        Filler9(Filler9),
        Filler10(Filler10),
        Filler11(Filler11),
        Filler12(Filler12),
        Filler13(Filler13),
        Filler14(Filler14),
        Filler15(Filler15),
        Filler16(Filler16),
        Filler17(Filler17),
        Filler18(Filler18),
        Filler19(Filler19),
        Filler20(Filler20),
        Filler21(Filler21),
        Filler22(Filler22),
        Filler23(Filler23),
        Filler24(Filler24),
        Filler25(Filler25),
        Filler26(Filler26),
        Filler27(Filler27),
        Filler28(Filler28),
        Filler29(Filler29),
        Filler30(Filler30),
        Filler31(Filler31),
        Filler32(Filler32),
        Filler33(Filler33),
        Filler34(Filler34),
        Filler35(Filler35),
        Filler36(Filler36),
        Filler37(Filler37),
        Filler38(Filler38),
        Filler39(Filler39),
    }
}

use action::*;
use arms::*;

#[inline(never)]
pub fn encode_named(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}

#[inline(never)]
pub fn encode_unnamed(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(a)
}

pub fn encode_grouping(g: &Grouping) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(g)
}
fn check(a: &Action, named_want: &[u8], unnamed_want: &[u8]) {
    assert_eq!(encode_named(black_box(a)).unwrap(), named_want);
    assert_eq!(encode_unnamed(black_box(a)).unwrap(), unnamed_want);
}

fn main() {
    check(&Action::ScheduleCancel(ScheduleCancelAction { time: Some(5) }),
          b"\x82\xa4type\xaescheduleCancel\xa4time\x05", b"\x92\xaescheduleCancel\x05");
    check(&Action::ScheduleCancel(ScheduleCancelAction { time: None }),
          b"\x81\xa4type\xaescheduleCancel", b"\x91\xaescheduleCancel");
    check(&Action::ReassessFees(ReassessFeesAction {}),
          b"\x81\xa4type\xacreassessFees", b"\x91\xacreassessFees");
    check(&Action::CDeposit2(CDeposit2Action { wei: 300 }),
          b"\x82\xa4type\xa9cDeposit2\xa3wei\xcd\x01\x2c", b"\x92\xa9cDeposit2\xcd\x01\x2c");
    check(&Action::SetReferrer(SetReferrerAction { code: "AB".into() }),
          b"\x82\xa4type\xabsetReferrer\xa4code\xa2AB", b"\x92\xabsetReferrer\xa2AB");
    check(&Action::SetDisplayName(SetDisplayNameAction { display_name: "n".into() }),
          b"\x82\xa4type\xaesetDisplayName\xabdisplayName\xa1n", b"\x92\xaesetDisplayName\xa1n");
    check(&Action::RegisterReferrer(RegisterReferrerAction { code: "C".into() }),
          b"\x82\xa4type\xb0registerReferrer\xa4code\xa1C", b"\x92\xb0registerReferrer\xa1C");
    check(&Action::CreateSubAccount(CreateSubAccountAction { name: "s".into() }),
          b"\x82\xa4type\xb0createSubAccount\xa4name\xa1s", b"\x92\xb0createSubAccount\xa1s");
    check(&Action::ValidatorL1Stream(ValidatorL1StreamAction { risk_free_rate: "0.05".into() }),
          b"\x82\xa4type\xb1validatorL1Stream\xacriskFreeRate\xa40.05", b"\x92\xb1validatorL1Stream\xa40.05");
    check(&Action::ReserveRequestWeight(ReserveRequestWeightAction { weight: 7, destination: None }),
          b"\x82\xa4type\xb4reserveRequestWeight\xa6weight\x07", b"\x92\xb4reserveRequestWeight\x07");
    let d = Action::ReserveRequestWeight(ReserveRequestWeightAction { weight: 7, destination: Some(Default::default()) });
    assert!(encode_named(black_box(&d)).unwrap().ends_with(b"\xd9\x2a0x0000000000000000000000000000000000000000"));
    check(&Action::Order(OrderAction { orders: vec![], grouping: Grouping::Na, builder: None }),
          b"\x83\xa4type\xa5order\xa6orders\x90\xa8grouping\xa2na", b"\x93\xa5order\x90\xa2na");
    assert_eq!(encode_grouping(black_box(&Grouping::P(3))).unwrap(), b"\x81\xa1p\x03");
    let mut lv = Vec::new();
    lens::put_lens(black_box(&mut lv), 2);
    assert_eq!(lv, b"\x82\x92");
    for k in 0..3u16 {
        let f = Action::Filler3(Filler3 { f0: k, ..Default::default() });
        assert!(!encode_named(black_box(&f)).unwrap().is_empty());
    }
    for (a, c) in [(lens::Abstraction::E, b'e'), (lens::Abstraction::I, b'i'), (lens::Abstraction::Z, b'z'),
                   (lens::Abstraction::U, b'u'), (lens::Abstraction::P, b'p')] {
        let x = Action::AgentSetAbstraction(AgentSetAbstractionAction { abstraction: a });
        let n = encode_named(black_box(&x)).unwrap();
        assert_eq!(&n[..], &[b"\x82\xa4type\xb3agentSetAbstraction\xababstraction\xa1".as_slice(), &[c]].concat()[..]);
        let u = encode_unnamed(black_box(&x)).unwrap();
        assert_eq!(&u[..], &[b"\x92\xb3agentSetAbstraction\xa1".as_slice(), &[c]].concat()[..]);
    }
    println!("ok");
}
