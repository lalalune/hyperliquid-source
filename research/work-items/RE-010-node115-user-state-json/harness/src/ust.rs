//! `Locus.ust`: the state of one user.
use crate::base::*;
use serde::Deserialize as De;

#[derive(De, Clone, Copy, Default)]
pub enum UserAbstraction {
    #[default]
    #[serde(rename = "d", alias = "default", alias = "dexAbstraction", alias = "e")] Default,
    #[serde(rename = "disabled", alias = "i")] Disabled,
    #[serde(rename = "z")] Zero,
    #[serde(rename = "u", alias = "unifiedAccount")] UnifiedAccount,
    #[serde(rename = "p", alias = "portfolioMargin")] PortfolioMargin,
}
#[derive(De)]
pub struct UserState {
    #[serde(default)] pub ln: u64,
    #[serde(default)] pub R: usize,
    #[serde(default)] pub C: i64,
    #[serde(default)] pub P: i64,
    #[serde(default)] pub t: Time,
    #[serde(default)] pub no: usize,
    #[serde(default)] pub f: bool,
    #[serde(default)] pub r: usize,
    #[serde(default)] pub a: UserAbstraction,
    #[serde(default)] pub s: Option<bool>,
}
const _: () = {
    use std::mem::offset_of;
    assert!(std::mem::size_of::<UserState>() == 64);
    assert!(offset_of!(UserState, ln) == 0 && offset_of!(UserState, R) == 8 && offset_of!(UserState, C) == 16 && offset_of!(UserState, P) == 24);
    assert!(offset_of!(UserState, no) == 32 && offset_of!(UserState, r) == 40 && offset_of!(UserState, t) == 48);
    assert!(offset_of!(UserState, a) == 60 && offset_of!(UserState, s) == 61 && offset_of!(UserState, f) == 62);
};

fn use_it<'a, T: De<'a>>(b: &'a [u8]) {
    let _ = std::hint::black_box(serde_json::from_str::<T>(std::str::from_utf8(b).unwrap_or("")));
}
/// Further users of the readers of single values: the node has hundreds of records with such fields.
macro_rules! others { ($($n:ident)*) => { $(
    #[derive(De)] pub struct $n { pub x: usize, pub ln: u64, pub f: bool, pub s: Option<bool>, pub a: UserAbstraction, pub t: Time, pub c: i64, pub q: Option<u64>, pub y: usize, pub d: i64, pub e: Option<bool>, pub g: UserAbstraction, pub h: u64, pub u: Time, pub z: bool }
)* } }
others!(One Two Three);
/// A reader that owns an `std::io::Error`: its drop is a second user of the drop of that type beside the JSON readers.
#[cfg(second_copy)]
struct Failing(Option<std::io::Error>);
#[cfg(second_copy)]
impl std::io::Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> { match self.0.take() { Some(e) => Err(e), None => Ok(0) } }
}
pub fn run(b: &[u8]) {
    #[cfg(second_copy)]
    let _ = std::hint::black_box(serde_json::from_reader::<_, u64>(Failing(Some(std::io::Error::last_os_error()))));
    use_it::<SeqMap<User, UserState>>(b);
    use_it::<Vec<One>>(b);
    use_it::<Vec<(One, Two)>>(b);
    use_it::<(User, Three)>(b);
}
