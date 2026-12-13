//! #115 layout probes for weight dispatch. Only the field positions read
//! by these three functions are modeled. The enum scaffold is from the
//! earlier RE-010 action logic fixture. Opaque payloads impose layout only.
#![forbid(unsafe_code)]
use std::num::NonZeroU64 as Weight;
#[repr(C)]
pub struct ReferenceOracle(pub [u64; 3], pub u64, pub [u64; 3], pub u64);
pub enum Inner {
    V0,
    V1,
    V2,
    V3(Vec<u64>),
    V4,
    V5(Vec<u64>, [u64; 8]),
    V6,
}
#[repr(C)]
pub struct Rows(u64, Vec<u64>);
pub enum Outer {
    Single(Inner),
    Many(Rows),
}
#[repr(u8)]
pub enum Hip {
    H0,
    H1,
    H2(u64, Vec<u64>),
    H3,
    H4,
    H5,
    H6,
    H7,
    H8,
    H9,
    H10,
    H11,
    H12,
    H13,
    H14,
    H15,
    H16,
    H17(Outer),
}

#[repr(C)]
pub struct Count(pub Vec<u64>);
pub type OrderAction = Count;
pub type CancelAction = Count;
pub type ModifyWire56 = [u64; 7];
pub type SingleModifyAction = [u64; 10];
pub type Flag55Action = [u64; 11];
#[repr(u64)]
pub enum Inner134 {
    I00([u64; 32]),
    I01,
    I02,
    I03,
    I04,
    I05,
    I06,
    I07,
    I08,
    I09,
    I0a,
    I0b,
    I0c,
    I0d,
    I0e,
    I0f,
    I10,
    I11,
    I12,
    I13,
    I14,
    I15,
    I16,
    I17,
    I18,
    I19,
    I1a,
    I1b,
    I1c,
    I1d,
    I1e,
    I1f,
    I20,
    I21,
    I22,
    I23,
    I24,
    I25,
    I26,
    I27,
    I28,
    I29,
    I2a,
    I2b,
    I2c,
    I2d,
    I2e,
    I2f,
    I30,
    I31,
    I32,
    I33,
    I34,
    I35,
    I36,
    I37,
    I38,
    I39,
    I3a,
    I3b,
    I3c,
    I3d,
    I3e,
    I3f,
    I40,
    I41,
    I42,
    I43,
    I44,
    I45,
    I46,
    I47,
    I48,
    I49,
    I4a,
    I4b,
    I4c,
    I4d,
    I4e,
    I4f,
    I50,
    I51,
    I52,
    I53,
    I54,
    I55,
    I56,
    I57,
    I58,
    I59,
    I5a,
    I5b,
    I5c,
    I5d,
    I5e,
    I5f,
    I60,
    I61,
    I62,
    I63,
    I64,
    I65,
    I66,
    I67,
    I68,
    I69,
    I6a,
    I6b,
    I6c,
    I6d,
    I6e,
    I6f,
    I70,
    I71,
    I72,
    I73,
    I74,
    I75,
    I76,
    I77,
    I78,
    I79,
    I7a,
    I7b,
    I7c,
    I7d,
    I7e,
    I7f,
    I80,
    I81,
    I82,
    I83,
    I84,
    I85,
}

#[repr(C)]
pub struct WrapperAct {
    pub pad: [u64; 2],
    pub count: usize,
    pub inner: Box<Action>,
}

pub enum Action {
    A86,
    A87,
    A88(OrderAction),
    A89(CancelAction),
    A8a(CancelAction),
    A8b,
    A8c,
    A8d,
    A8e,
    A8f,
    A90,
    A91,
    A92(SingleModifyAction),
    A93,
    A94(Vec<ModifyWire56>),
    A95,
    A96,
    A97,
    A98,
    A99,
    Inner(Inner134),
    A9b,
    A9c,
    A9d,
    A9e(ReferenceOracle),
    A9f,
    Aa0,
    Aa1,
    Aa2,
    Aa3,
    Aa4,
    Aa5,
    Aa6,
    Aa7,
    Aa8,
    Aa9,
    Aaa(Flag55Action),
    Aab,
    Aac,
    Aad,
    Aae,
    Aaf,
    Ab0,
    Ab1,
    Ab2,
    Ab3,
    Ab4,
    Ab5,
    Ab6,
    Ab7,
    Ab8,
    Ab9,
    Aba(WrapperAct),
    Abb,
    Abc,
    Abd,
    Abe,
    Abf,
    Ac0,
    Ac1,
    Ac2,
    Ac3,
    Ac4,
    Ac5,
    Ac6,
    Ac7,
    Ac8,
    Ac9,
    Aca(Hip),
    Acb,
    Acc,
    Acd,
    Ace,
    Acf,
    Ad0,
    Ad1,
    Ad2,
    Ad3,
    Ad4,
    Ad5,
    Ad6,
    Ad7,
    Ad8,
    Ad9,
    Ada,
    Adb,
    Adc,
    Add,
    Ade,
    Adf,
    Ae0,
    Ae1,
}

fn count(n: u64) -> Weight {
    Weight::new(n).unwrap_or(Weight::MIN)
}
fn grouped(n: u64) -> Weight {
    count(n / 20 + 1)
}
#[inline(never)]
pub fn weight(a: &Action) -> Weight {
    match a {
        Action::A88(v) | Action::A89(v) | Action::A8a(v) => count(v.0.len() as u64),
        Action::A94(v) => count(v.len() as u64),
        Action::Aba(w) => multi(w),
        Action::A9e(r) => grouped(r.3.saturating_add(r.1)),
        Action::Aca(h) => hip(h),
        Action::A86
        | Action::A87
        | Action::A8b
        | Action::A8c
        | Action::A8d
        | Action::A8e
        | Action::A8f
        | Action::A90
        | Action::A91
        | Action::A92(_)
        | Action::A93
        | Action::A95
        | Action::A96
        | Action::A97
        | Action::A98
        | Action::A99
        | Action::Inner(_)
        | Action::A9b
        | Action::A9c
        | Action::A9d
        | Action::A9f
        | Action::Aa0
        | Action::Aa1
        | Action::Aa2
        | Action::Aa3
        | Action::Aa4
        | Action::Aa5
        | Action::Aa6
        | Action::Aa7
        | Action::Aa8
        | Action::Aa9
        | Action::Aaa(_)
        | Action::Aab
        | Action::Aac
        | Action::Aad
        | Action::Aae
        | Action::Aaf
        | Action::Ab0
        | Action::Ab1
        | Action::Ab2
        | Action::Ab3
        | Action::Ab4
        | Action::Ab5
        | Action::Ab6
        | Action::Ab7
        | Action::Ab8
        | Action::Ab9
        | Action::Abb
        | Action::Abc
        | Action::Abd
        | Action::Abe
        | Action::Abf
        | Action::Ac0
        | Action::Ac1
        | Action::Ac2
        | Action::Ac3
        | Action::Ac4
        | Action::Ac5
        | Action::Ac6
        | Action::Ac7
        | Action::Ac8
        | Action::Ac9
        | Action::Acb
        | Action::Acc
        | Action::Acd
        | Action::Ace
        | Action::Acf
        | Action::Ad0
        | Action::Ad1
        | Action::Ad2
        | Action::Ad3
        | Action::Ad4
        | Action::Ad5
        | Action::Ad6
        | Action::Ad7
        | Action::Ad8
        | Action::Ad9
        | Action::Ada
        | Action::Adb
        | Action::Adc
        | Action::Add
        | Action::Ade
        | Action::Adf
        | Action::Ae0
        | Action::Ae1 => Weight::MIN,
    }
}
#[inline(never)]
pub fn multi(w: &WrapperAct) -> Weight {
    let n = weight(&w.inner)
        .get()
        .saturating_mul(count(w.count as u64).get());
    count(n)
}
#[inline(never)]
pub fn hip(h: &Hip) -> Weight {
    match h {
        Hip::H0
        | Hip::H1
        | Hip::H3
        | Hip::H4
        | Hip::H5
        | Hip::H6
        | Hip::H7
        | Hip::H8
        | Hip::H9
        | Hip::H10
        | Hip::H11
        | Hip::H12
        | Hip::H13
        | Hip::H14
        | Hip::H15
        | Hip::H16 => Weight::MIN,
        Hip::H2(_, v) => grouped(v.len() as u64),
        Hip::H17(Outer::Many(Rows(_, v))) => grouped(v.len() as u64),
        Hip::H17(Outer::Single(n)) => match n {
            Inner::V3(v) => count(v.len() as u64),
            Inner::V4 => count(20),
            Inner::V5(v, _) => count(v.len() as u64),
            Inner::V0 | Inner::V1 | Inner::V2 | Inner::V6 => Weight::MIN,
        },
    }
}
