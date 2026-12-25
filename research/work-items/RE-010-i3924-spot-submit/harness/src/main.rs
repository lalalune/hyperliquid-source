use std::hint::black_box;
use ext::{Dec, Error, Registry};
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User(pub [u8; 20]);
#[repr(C)]
pub struct SpotInfo { pub head: [u8; 0x49], pub wei_decimals: u8, pub tail: [u8; 0x158 - 0x4a] }
#[repr(C)]
pub struct State {
    pub head: [u64; 18],
    pub tokens: Registry,
    pub spot: Vec<SpotInfo>,
    pub body: [u8; HALTED - 0xc0],
    pub halted: bool,
}
pub enum Kind { A(u64), B(u64), C(u64), D }
pub struct Big(pub std::num::NonZeroU64, pub [u64; 10]);
pub struct Req {
    pub from: User,
    pub to: User,
    pub token: usize,
    pub wei: u64,
    pub via: Option<User>,
    pub mode: Option<u64>,
    pub extra: Option<Big>,
    pub kind: Kind,
}
#[cfg(not(recording))]
const HALTED: usize = 0x42ac;
#[cfg(recording)]
const HALTED: usize = 0x4e1c;
pub type Reply = Result<(), Error>;
impl State {
    #[inline(never)]
    pub fn submit(&mut self, from: &User, to: &User, token: &str, amount: &String, mode: Option<u64>) -> Reply {
        let index = self.token_index(token)?;
        let dec = ext::parse(amount)?;
        let info = self.spot.get(index).unwrap();
        let wei = ext::to_wei(&dec, true, info.wei_decimals)?;
        let req = Req { from: *from, to: *to, token: index, wei, via: None, mode, extra: None, kind: Kind::D };
        self.apply(&req)?;
        Ok(())
    }
    fn token_index(&self, token: &str) -> Result<usize, Error> {
        if self.halted {
            return Err(Error::Halted);
        }
        ext::index_of(token, &self.tokens).ok_or_else(|| Error::UnknownToken(token.to_owned()))
    }
    #[inline(never)]
    fn apply(&mut self, req: &Req) -> Result<(String, u64, u64), Error> {
        black_box(req);
        black_box(&mut *self);
        match black_box(self.head[0]) { 0 => Err(Error::NoToken), n => Ok((n.to_string(), n, n + 1)) }
    }
}
#[inline(never)]
fn others(s: &mut State, u: &User, r: &Req) -> Reply {
    black_box(s.apply(r)?);
    s.submit(u, u, "x", &String::new(), None)
}
fn main() {
    black_box(others as fn(&mut State, &User, &Req) -> Reply);
    black_box(drop::<Error> as fn(Error));
    black_box(State::submit as fn(&mut State, &User, &User, &str, &String, Option<u64>) -> Reply);
}
