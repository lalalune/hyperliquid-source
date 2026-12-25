//! Probe-only account layouts adapted from RE-008-node115-error-debug (MIT).
#[derive(Clone, Copy)]
pub struct Address([u8; 20]);

impl std::fmt::Display for Address {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("0x")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

macro_rules! account {
    ($name:ident) => {
        pub struct $name(pub Address);
        impl std::fmt::Debug for $name {
            #[inline(always)]
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let address = self.0;
                write!(f, concat!(stringify!($name), "({})"), address)
            }
        }
    };
}

account!(Validator);
account!(Broadcaster);

impl std::fmt::Display for Validator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
