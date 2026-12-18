use rmp_serde::decode::Error;
use serde::{
    de::{value::SeqDeserializer, SeqAccess},
    Deserialize,
};
use std::{hint::black_box, iter::Copied, marker::PhantomData, slice::Iter};
type Input<'a> = SeqDeserializer<Copied<Iter<'a, u8>>, Error>;
#[derive(Deserialize)]
pub enum Choice {
    A([u64; 30]),
    B([u64; 30]),
}
pub struct Bridge2 {
    pub flag: Choice,
    pub a: [u64; 30],
}
pub struct ExchangeMisc {
    pub flag: Choice,
}
pub fn keep() {
    use serde::de::Visitor;
    black_box(BridgeVisitor::visit_u8::<Error> as *const ());
    black_box(ExchangeVisitor::visit_u8::<Error> as *const ());
    black_box(rmp_serde::from_slice::<(String, u64, bool)> as *const ());
    black_box(rmp_serde::from_slice::<Vec<u64>> as *const ());
    black_box(<Input as SeqAccess>::next_element_seed::<PhantomData<Bridge2>> as *const ());
    black_box(<Input as SeqAccess>::next_element_seed::<PhantomData<ExchangeMisc>> as *const ());
}
macro_rules! record {
    ($record:ident,$visitor:ident) => {
        pub struct $visitor;
        impl<'de> serde::de::Visitor<'de> for $visitor {
            type Value = $record;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str(concat!("struct ", stringify!($record)))
            }
            #[inline(never)]
            fn visit_u8<E: serde::de::Error>(self, byte: u8) -> Result<Self::Value, E> {
                Err(E::invalid_type(
                    serde::de::Unexpected::Unsigned(byte.into()),
                    &self,
                ))
            }
        }
        impl<'de> Deserialize<'de> for $record {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                d.deserialize_struct(stringify!($record), &[], $visitor)
            }
        }
    };
}
record!(Bridge2, BridgeVisitor);
record!(ExchangeMisc, ExchangeVisitor);
