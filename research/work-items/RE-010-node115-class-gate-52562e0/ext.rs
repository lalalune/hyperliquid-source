use std::sync::LazyLock;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Json(Box<usize>) = 0xc2,
    Class = 0x185,
    Other([u128; 6]) = 417,
}
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class { C0, C1, C2, C3, C4 }
pub struct Info { pub pad: [u64; 7], pub misc: [u8; 4], pub class: Class }
pub static DEFAULT: LazyLock<Info> = LazyLock::new(|| Info { pad: [0; 7], misc: [0; 4], class: Class::C2 });
