// MIT. Action dispatch, node #115. Stand-ins constrain layout and call ABI only.
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(u16)]
pub enum Error {
    Layout([u128; 6]) = 0,
    Message(&'static str) = 0xee,
    TooLong(*const String) = 0x158,
    Amount(u64) = 0x154,
    Last = 417,
}
type Reply = Result<u64, Error>;
type Key = [u8; 20];
#[derive(Clone)]
pub struct Spec {
    name: String,
    size: u8,
    wei: u8,
}
#[cfg(not(test))]
extern "Rust" {
    fn check_name(name: &String) -> Result<(), Error>;
}
#[cfg(not(test))]
mod submit {
    use super::*;
    extern "Rust" {
        fn put(
            state: &mut u64,
            user: Key,
            spec: Spec,
            n: u64,
            flag: u64,
            value: u64,
            label: Option<&str>,
        ) -> Reply;
    }
    #[inline(never)]
    pub fn submit(
        state: &mut u64,
        user: Key,
        spec: Spec,
        n: u64,
        flag: u64,
        value: u64,
        label: Option<&str>,
    ) -> Reply {
        unsafe { put(state, user, spec, n, flag, value, label) }
    }
}
fn check(spec: &Spec) -> Result<(), Error> {
    unsafe { check_name(&spec.name) }?;
    if spec.size > spec.wei || spec.wei > 10 {
        return Err(Error::Message("must have szDecimals <= weiDecimals <= 10"));
    }
    Ok(())
}
mod validation {
    use super::*;
    pub fn validate(spec: Spec) -> Result<Spec, Error> {
        check(&spec)?;
        Ok(spec)
    }
}
use validation::validate;
#[no_mangle]
pub fn deploy(
    state: &mut u64,
    user: Key,
    input: &Spec,
    value: u64,
    label: Option<&String>,
) -> Reply {
    if let Some(s) = label {
        if s.len() > 100 {
            return Err(Error::TooLong(s));
        }
    }
    // Keep the length check separate from the conversion to a borrowed slice.
    let label = label.as_deref().map(String::as_str);
    submit::submit(
        state,
        user,
        {
            let spec = input.clone();
            validate(spec)?
        },
        100000,
        1,
        if value < 0xccccccccccccccc {
            value
        } else {
            return Err(Error::Amount(value));
        },
        label,
    )
}
#[cfg(not(test))]
#[no_mangle]
pub fn validate_owned(spec: Spec) -> Result<Spec, Error> {
    validate(spec)
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box(validate_owned as *const ());
    std::hint::black_box(deploy as *const ());
}

// Only these synthetic boundaries run. They check argument forwarding and order.
#[cfg(test)]
unsafe fn check_name(name: &String) -> Result<(), Error> {
    match name.as_str() {
        "reject" => Err(Error::Last),
        "panic" => panic!("name boundary"),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod submit {
    use super::*;
    pub fn submit(
        state: &mut u64,
        user: Key,
        spec: Spec,
        n: u64,
        flag: u64,
        value: u64,
        label: Option<&str>,
    ) -> Reply {
        assert_eq!(user, [0xab; 20]);
        assert_eq!((n, flag), (100000, 1));
        assert_eq!(spec.name, "coin");
        assert_eq!((spec.size, spec.wei), (10, 10));
        assert_ne!(spec.name.as_ptr() as u64, *state);
        assert!(label.is_none_or(|s| s.bytes().all(|c| c == b'a')));
        *state = label.map_or(u64::MAX, |s| s.len() as u64);
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
    const USER: Key = [0xab; 20];

    #[test]
    fn layout() {
        assert_eq!(std::mem::size_of::<Spec>(), 32);
        assert_eq!(std::mem::offset_of!(Spec, size), 24);
        assert_eq!(std::mem::offset_of!(Spec, wei), 25);
        assert_eq!(std::mem::size_of::<Reply>(), 112);
    }
    #[test]
    fn optional_bytes_before_name_and_amount() {
        let spec = Spec {
            name: "reject".into(),
            size: 11,
            wei: 10,
        };
        let mut state = 0;
        for label in ["a".repeat(101), "é".repeat(51)] {
            assert!(matches!(deploy(&mut state,USER,&spec,LIMIT,Some(&label)),
                Err(Error::TooLong(p)) if std::ptr::eq(p,&label)));
        }
        assert!(matches!(
            deploy(&mut state, USER, &spec, LIMIT, Some(&"é".repeat(50))),
            Err(Error::Last)
        ));
        assert_eq!(state, 0);
    }
    #[test]
    fn decimals_before_amount() {
        let mut state = 0;
        for size in 0..=u8::MAX {
            for wei in 0..=u8::MAX {
                let input = Spec {
                    name: "coin".into(),
                    size,
                    wei,
                };
                let out = deploy(&mut state, USER, &input, LIMIT, None);
                if size <= wei && wei <= 10 {
                    assert!(matches!(out, Err(Error::Amount(LIMIT))));
                } else {
                    assert!(matches!(
                        out,
                        Err(Error::Message("must have szDecimals <= weiDecimals <= 10"))
                    ));
                }
            }
        }
        assert_eq!(state, 0);
    }
    #[test]
    fn success_and_value_boundary() {
        let spec = Spec {
            name: "coin".into(),
            size: 10,
            wei: 10,
        };
        for label in [None, Some(String::new()), Some("a".repeat(100))] {
            for value in [0, LIMIT - 1, LIMIT, LIMIT + 1, u64::MAX] {
                let before = spec.name.as_ptr() as u64;
                let mut state = before;
                let result = deploy(&mut state, USER, &spec, value, label.as_ref());
                if value < LIMIT {
                    assert!(matches!(result,Ok(v) if v==value));
                    assert_eq!(state, label.as_ref().map_or(u64::MAX, |s| s.len() as u64));
                } else {
                    assert!(matches!(result,Err(Error::Amount(v)) if v==value));
                    assert_eq!(state, before);
                }
            }
        }
    }
    #[test]
    fn unwind_keeps_original() {
        let input = Spec {
            name: "panic".into(),
            size: 0,
            wei: 0,
        };
        assert!(std::panic::catch_unwind(|| deploy(&mut 0, USER, &input, 0, None)).is_err());
        assert_eq!(input.name, "panic");
    }
}
