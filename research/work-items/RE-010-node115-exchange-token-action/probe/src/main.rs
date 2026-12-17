//! Token action wrapper (#115 0x2c6bbf0).
use std::hint::black_box;
use std::panic::Location;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address([u8; 20]);

/// Stand-in with the size, the two tags and a nontrivial drop of the target's error.
#[repr(u16)]
pub enum Error {
    Zero = 0,
    Boxed(Box<dyn Fn()>) = 0x3d,
    Owned(String, String, Vec<u128>) = 0xf0,
    NoToken = 0x10a,
    Text(String) = 0x160,
    /// Makes the size 0x70, the alignment 16 and the tag of `Ok` 0x1a2.
    Last([u16; 3], [u128; 6]) = 0x1a1,
}

type Done = Result<(), Error>;

#[derive(Clone, Copy, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Mode {
    A,
    B,
    C,
    D,
    E,
}

pub struct User {
    words: [u64; 7],
    half: u32,
    mode: Mode, // +0x3c
}

#[derive(Clone, Copy)]
pub enum Asset {
    Token(u64),
    Other(u64),
}

/// 24 bytes. Only its tag is written by the wrapper.
type Extra = Option<(u64, u64)>;

#[repr(C)]
pub struct Exchange {
    head: [u64; 16],
    has_token: bool, // +0x80
    token: u64,      // +0x88
    body: [u64; 229],
    skip_e: u8,   // +0x7b8, compared with one
    skip_d: bool, // +0x7b9
    count: u64,
    users: *mut User,
}

impl Exchange {
    fn token(&self) -> Result<u64, Error> {
        self.has_token.then_some(self.token).ok_or(Error::NoToken)
    }

    /// Run `act` alone, or between the two balance steps that the user's mode needs.
    fn with_user(
        &mut self,
        skips: impl Fn(&Self, Mode) -> bool,
        user: &Address,
        extra: &mut Extra,
        token: u64,
        act: impl FnOnce(&mut Self) -> Done,
    ) -> Done {
        let last_user = *user;
        let mode = self.user(*user).mode;
        if skips(self, mode) {
            return act(self);
        }
        Self::check(*user, self)?;
        self.before(user, token, Asset::Token(token), extra, mode == Mode::E);
        let result = act(self);
        if mode == Mode::E {
            self.after_e(&last_user, token, Asset::Token(token));
        } else {
            report(self.after(user, token, Asset::Token(token), None, None));
        }
        result
    }

    #[inline(never)]
    pub fn token_action(&mut self, user: &Address, amount: u64) -> Done {
        let token = self.token()?;
        self.with_user(
            |exchange, mode| {
                if mode == Mode::E {
                    exchange.skip_e == 1
                } else {
                    exchange.skip_d || mode <= Mode::C
                }
            },
            user,
            &mut None,
            token,
            |exchange| Self::act(user, amount, exchange),
        )
    }
}

// Callees. Only their names, arguments and results matter; the bodies are stand-ins.

fn outcome(value: u64) -> Done {
    match black_box(value) {
        0 => Ok(()),
        1 => Err(Error::Last([1; 3], black_box([value as u128; 6]))),
        2 => panic!(),
        _ => Err(Error::NoToken),
    }
}

impl Exchange {
    #[inline(never)]
    fn user(&mut self, user: Address) -> &mut User {
        assert!(black_box(&user).0[1] != 4);
        self.count += 1;
        black_box(unsafe { &mut *self.users })
    }

    #[inline(never)]
    fn check(user: Address, exchange: &mut Exchange) -> Done {
        exchange.count += black_box(&user).0[3] as u64;
        outcome(exchange.count)
    }

    #[inline(never)]
    fn before(&mut self, user: &Address, token: u64, asset: Asset, extra: &mut Extra, e: bool) {
        assert!(black_box(user).0[1] != 4);
        let more = black_box(extra).take().unwrap_or((1, 2)).0;
        self.count += black_box(token) + more + black_box(e) as u64;
        black_box(asset);
    }

    #[inline(never)]
    fn act(user: &Address, amount: u64, exchange: &mut Exchange) -> Done {
        exchange.count += black_box(user).0[3] as u64 + black_box(amount);
        outcome(exchange.count)
    }

    #[inline(never)]
    #[track_caller]
    fn after_e(&mut self, user: &Address, token: u64, asset: Asset) {
        assert!(black_box(user).0[1] != 4);
        self.count += black_box(token);
        black_box(asset);
        black_box(Location::caller());
    }

    #[inline(never)]
    fn after(&mut self, user: &Address, token: u64, asset: Asset, x: Option<u64>, y: Option<u64>) -> Done {
        self.count += black_box(token) + black_box(user).0[3] as u64;
        black_box((asset, x, y));
        outcome(self.count)
    }
}

#[inline(never)]
fn log(error: Error) {
    assert!(!matches!(black_box(&error), Error::Text(_)));
}

fn report(done: Done) {
    if let Err(error) = done {
        log(error);
    }
}

/// Second callers, so that no callee is specialized for the wrapper.
#[inline(never)]
fn others(exchange: &mut Exchange, user: &Address, a: u64, error: Error) -> Done {
    let copy = *user;
    exchange.before(&copy, a, Asset::Other(a), &mut Some((a, a)), a == 4);
    exchange.after_e(&copy, a, Asset::Other(3));
    exchange.after(&copy, 1, Asset::Other(a), Some(a), Some(3))?;
    exchange.user(copy);
    Exchange::check(copy, exchange)?;
    Exchange::act(&copy, 3, exchange)?;
    log(error);
    exchange.token_action(user, a)
}

fn main() {
    black_box(others as fn(&mut Exchange, &Address, u64, Error) -> Done);
    black_box(drop as fn(Error));
    black_box(Exchange::token_action as fn(&mut Exchange, &Address, u64) -> Done);
}
