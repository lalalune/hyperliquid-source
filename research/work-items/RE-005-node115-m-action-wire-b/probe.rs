// MIT. Each type forces a distinct Serde blanket Expected implementation.
use serde_core::de::{Expected, Visitor};
use std::fmt;

macro_rules! probes {
    ($($name:ident => $description:literal),+) => {
        $(
            struct $name;
            impl<'de> Visitor<'de> for $name {
                type Value = ();
                fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                    out.write_str($description)
                }
            }
        )+
        fn main() {
            $(std::hint::black_box(&$name as &dyn Expected);)+
        }
    }
}

include!("names.rs");
