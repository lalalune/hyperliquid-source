use alt_state_decode::*;
use small_map::SmallMap;
use std::hint::black_box;

#[derive(serde::Deserialize)]
#[serde(transparent)]
pub struct Entry(pub ValidatorState);
type Map = SmallMap<User, Entry>;

#[inline(never)]
pub fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
        drop(black_box(serde_json::from_str::<SmallMap<User, L1Map<User, Delegation>>>(text)));
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Copy, Clone)]
struct User(H160);
impl Into<User> for H160 {
    fn into(self) -> User { User(self) }
}
impl<'de> serde::Deserialize<'de> for User {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        H160::deserialize(d).map(Into::into)
    }
}
#[derive(serde::Deserialize)]
pub struct Delegation {
    #[serde(alias = "locked_until")]
    pub t: Time,
    #[serde(alias = "wei")]
    pub w: Wei,
}

const _: () = assert!(size_of::<(User, L1Map<User, Delegation>)>() == 56);
const _: () = assert!(size_of::<(User, Delegation)>() == 48);
