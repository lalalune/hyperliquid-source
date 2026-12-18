//! MIT. Independent node #115 outcome name admission probe.
// The unobserved payload constrains layout only.
#[repr(u16)]
pub enum Error<'a> {
    Other = 0,
    TooLong(&'a String) = 0x158,
    Invalid(&'static str) = 0x191,
    Wide([u128; 6]) = 0x1a1,
}

const _: () = assert!(size_of::<Result<(), Error>>() == 112);

#[unsafe(no_mangle)]
pub fn validate(name: &String) -> Result<(), Error<'_>> {
    short(name)?;
    if name.starts_with("template:") {
        return Err(Error::Invalid("name cannot start with the template prefix"));
    }
    Ok(())
}

fn short(name: &String) -> Result<(), Error<'_>> {
    if name.len() <= 100 {
        Ok(())
    } else {
        Err(Error::TooLong(name))
    }
}
