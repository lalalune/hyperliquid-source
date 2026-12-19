// RE-010 #3924. Adapted from RE-010-node115-class-gate-52562e0 and
// RE-004-node115-open-order-row. Field names other than the observed class are provisional.
#![forbid(unsafe_code)]
use std::sync::LazyLock;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Json(Box<usize>) = 0xc2,
    Class = 0x185,
    Other([u128; 6]) = 417,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User(pub [u8; 20]);
impl std::hash::Hash for User {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    C0,
    C1,
    C2,
    C3,
    C4,
}
#[repr(C)]
pub struct Time {
    pub day: std::num::NonZeroI32,
    pub sec: u32,
    pub ns: u32,
}
pub struct Info {
    pub prefix: [u64; 4],
    pub time: Time,
    pub option: Option<bool>,
    pub flag: bool,
    pub class: Class,
    pub count: u64,
    pub other: u64,
}
impl Default for Info {
    fn default() -> Self {
        Self {
            prefix: [0; 4],
            time: Time {
                day: std::num::NonZeroI32::new(1970 << 13 | 1 << 4 | 10).unwrap(),
                sec: 0,
                ns: 0,
            },
            class: Class::C0,
            option: None,
            flag: false,
            count: 0,
            other: 0,
        }
    }
}
pub static DEFAULT: LazyLock<Info> = LazyLock::new(Info::default);
const _: () = {
    assert!(std::mem::offset_of!(Info, class) == 60);
};
const _: () = {
    assert!(std::mem::size_of::<Info>() == 64);
    assert!(std::mem::size_of::<LazyLock<Info>>() == 72);
    assert!(std::mem::offset_of!(Info, time) == 48);
    assert!(std::mem::offset_of!(Info, option) == 61);
    assert!(std::mem::offset_of!(Info, flag) == 62);
};
