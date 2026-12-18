// MIT. ELF probe for the SpotDeploy token specification. Only the two
// observed failures and layout constraints are modelled.
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(u16)]
pub enum Error {
    Layout([u128; 6]) = 0,
    Message(&'static str) = 0xee,
    InvalidName = 0xfb,
    Last = 0x1a1,
}

pub struct TokenSpec {
    name: String,
    size_decimals: u8,
    wei_decimals: u8,
}

#[cfg(not(test))]
extern "Rust" {
    fn check_name(name: &String) -> Result<(), Error>;
}

pub fn check(name: &String, size: u8, wei: u8) -> Result<(), Error> {
    // The call is left undefined in the object. The name borrow lasts
    // through the call. The linked callee's Rust types remain inferred.
    unsafe { check_name(name) }?;
    if size > wei || wei > 10 {
        return Err(Error::Message("must have szDecimals <= weiDecimals <= 10"));
    }
    Ok(())
}

#[no_mangle]
pub fn validate(spec: TokenSpec) -> Result<TokenSpec, Error> {
    check(&spec.name, spec.size_decimals, spec.wei_decimals)?;
    Ok(spec)
}

// Test boundary only. This does not implement the name validator.
#[cfg(test)]
unsafe fn check_name(name: &String) -> Result<(), Error> {
    if name.is_empty() {
        Err(Error::InvalidName)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        assert_eq!(std::mem::size_of::<Result<TokenSpec, Error>>(), 112);
        assert_eq!(std::mem::size_of::<TokenSpec>(), 32);
        assert_eq!(std::mem::offset_of!(TokenSpec, size_decimals), 24);
        assert_eq!(std::mem::offset_of!(TokenSpec, wei_decimals), 25);
    }

    #[test]
    fn name_precedes_decimals() {
        let input = TokenSpec {
            name: String::new(),
            size_decimals: 255,
            wei_decimals: 11,
        };
        assert!(matches!(validate(input), Err(Error::InvalidName)));
    }

    #[test]
    fn decimal_domain() {
        for size in 0..=u8::MAX {
            for wei in 0..=u8::MAX {
                let input = TokenSpec {
                    name: "AAA".into(),
                    size_decimals: size,
                    wei_decimals: wei,
                };
                let ptr = input.name.as_ptr();
                // SETA on size,wei and SETAE on wei,11 feed OR in both FDEs.
                match validate(input) {
                    Ok(spec) => {
                        assert!(wei < 11 && size <= wei);
                        assert_eq!((spec.size_decimals, spec.wei_decimals), (size, wei));
                        assert_eq!(spec.name.as_ptr(), ptr);
                        assert_eq!(spec.name, "AAA");
                    }
                    Err(Error::Message(text)) => {
                        assert!(wei >= 11 || size > wei);
                        assert_eq!(text, "must have szDecimals <= weiDecimals <= 10");
                    }
                    _ => panic!("unexpected name failure"),
                }
            }
        }
    }
}
