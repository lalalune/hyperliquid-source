// MIT. RE-010, node #115. Static processor comparison only.
// The near-even branch weights in census.py use this hint for layout.
fn name_ok(name: String) -> Result<String, Error> {
    if name.len() < 101 {
        std::hint::cold_path();
        Ok(name)
    } else {
        Err(Error::Long)
    }
}
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];
#[repr(u16)]
pub enum Error {
    First = 0,
    ZeroIn = 0x30,
    ZeroOut = 0x31,
    Large(u64) = 0x154,
    Missing = 0x156,
    Long = 0x158,
    Step = 0x19b,
    Opaque([std::mem::MaybeUninit<u128>; 6]) = 417,
}
#[repr(C)]
pub struct Input {
    name: String,
    amount: u64,
    deposit: bool,
}
#[repr(C)]
pub struct State {
    #[cfg(not(recording))]
    prefix: [u64; 248],
    #[cfg(recording)]
    prefix: [u64; 614],
    dex: u64,
}
#[repr(C)]
pub struct Row {
    prefix: [u64; 10],
    index: u64,
}
#[allow(dead_code)]
pub struct Args<'a> {
    index: &'a u64,
    user: &'a Key,
    name: String,
    amount: &'a u64,
    deposit: &'a bool,
}
// Only the discriminator of Default is established here.
pub enum Mode {
    One(u64, u64),
    Two(u64),
    Default,
}
#[cfg(test)]
use tests::{lookup, submit};
type Reply = Result<(), Error>;
#[cfg(not(test))]
extern "Rust" {
    fn lookup<'r>(reg: &'r u64, name: &str) -> Result<&'r Row, Error>;
}
mod submit {
    use super::*;
    #[cfg(not(test))]
    extern "Rust" {
        fn submit(s: &mut State, user: Key, index: u64, mode: Mode, a: Args) -> Reply;
    }
    #[inline(never)]
    pub fn run<'a, F: FnOnce() -> Args<'a>>(
        s: &mut State,
        user: Key,
        index: u64,
        mode: Mode,
        a: F,
    ) -> Reply {
        unsafe { submit(s, user, index, mode, a()) }
    }
}
#[no_mangle]
pub fn transfer(s: &mut State, user: &Key, input: Input) -> Reply {
    let Input {
        name,
        amount,
        deposit,
    } = input;
    let name = name_ok(name)?;
    let amount = validate_amount(amount)?;
    if amount == 0 {
        if deposit {
            return Err(Error::ZeroIn);
        } else {
            return Err(Error::ZeroOut);
        }
    }
    if amount % 1_000_000_000 != 0 {
        return Err(Error::Step);
    }
    let index = unsafe { lookup(&s.dex, &name) }?.index;
    if index == 0 {
        return Err(Error::Missing);
    }
    let value = amount;
    dispatch(s, user, index, Mode::Default, || Args {
        index: &index,
        user,
        name,
        amount: &value,
        deposit: &deposit,
    })
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box(transfer as *const ());
}

fn validate_amount(n: u64) -> Result<u64, Error> {
    if n < 0x0ccc_cccc_cccc_cccc {
        Ok(n)
    } else {
        Err(Error::Large(n))
    }
}
fn dispatch<'a, F: FnOnce() -> Args<'a>>(
    s: &mut State,
    user: &Key,
    i: u64,
    mode: Mode,
    args: F,
) -> Reply {
    submit::run(s, *user, i, mode, args)
}
#[no_mangle]
pub fn validate_owned(name: String) -> Result<String, Error> {
    name_ok(name)
}
#[cfg(test)]
mod tests {
    use super::*;
    const STEP: u64 = 1_000_000_000;
    const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
    static ZERO: Row = Row {
        prefix: [0; 10],
        index: 0,
    };
    static GOOD: Row = Row {
        prefix: [0; 10],
        index: 7,
    };
    pub(super) unsafe fn lookup(reg: &u64, name: &str) -> Result<&'static Row, Error> {
        assert_eq!(*reg, 42);
        match name {
            "fail" => Err(Error::Large(19)),
            "zero" => Ok(&ZERO),
            _ => Ok(&GOOD),
        }
    }
    pub(super) unsafe fn submit(
        s: &mut State,
        user: Key,
        index: u64,
        mode: Mode,
        a: Args,
    ) -> Reply {
        assert_eq!(user, [11; 20]);
        assert_eq!(&user, a.user);
        assert_eq!(index, 7);
        assert_eq!(*a.index, index);
        assert!(matches!(mode, Mode::Default));
        assert_eq!(*a.amount % STEP, 0);
        s.dex = *a.amount;
        s.prefix[0] = *a.deposit as u64;
        s.prefix[1] = a.name.len() as u64;
        if a.name == "rejected" {
            return Err(Error::Step);
        }
        Ok(())
    }
    fn run(name: &str, amount: u64, deposit: bool) -> Reply {
        let mut state = State {
            prefix: std::array::from_fn(|_| 0),
            dex: 42,
        };
        let result = transfer(
            &mut state,
            &[11; 20],
            Input {
                name: name.into(),
                amount,
                deposit,
            },
        );
        if result.is_ok() || name == "rejected" {
            assert_eq!(
                (state.dex, state.prefix[0], state.prefix[1]),
                (amount, deposit as u64, name.len() as u64)
            );
        } else {
            assert_eq!(state.dex, 42);
        }
        result
    }
    #[test]
    fn projection() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<Reply>(), 112);
        assert_eq!(size_of::<Args>(), 56);
        assert_eq!(offset_of!(Input, amount), 24);
        assert_eq!(offset_of!(Input, deposit), 32);
        assert_eq!(offset_of!(Row, index), 80);
        assert_eq!(
            offset_of!(State, dex),
            if cfg!(recording) { 0x1330 } else { 0x7c0 }
        );
    }
    #[test]
    fn byte_limit() {
        assert!(run(&"é".repeat(50), STEP, true).is_ok());
        assert!(matches!(
            run(&("é".repeat(50) + "x"), u64::MAX, true),
            Err(Error::Long)
        ));
    }
    #[test]
    fn amount_order() {
        assert!(matches!(run("fail", LIMIT - 1, false), Err(Error::Step)));
        for n in [LIMIT, u64::MAX] {
            assert!(matches!(run("fail",n,false),Err(Error::Large(v)) if v==n));
        }
        assert!(matches!(run("fail", 0, false), Err(Error::ZeroOut)));
        assert!(matches!(run("fail", 0, true), Err(Error::ZeroIn)));
        for n in [1, STEP - 1, STEP + 1] {
            assert!(matches!(run("fail", n, true), Err(Error::Step)));
        }
    }
    #[test]
    fn resolution_and_submit() {
        assert!(matches!(run("fail", STEP, true), Err(Error::Large(19))));
        assert!(matches!(run("zero", STEP, false), Err(Error::Missing)));
        assert!(run("", LIMIT / STEP * STEP, false).is_ok());
        assert!(matches!(run("rejected", STEP, true), Err(Error::Step)));
    }
}
