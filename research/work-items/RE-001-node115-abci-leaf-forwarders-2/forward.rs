use chrono::NaiveDate;
use constructor::{leaf, Root};
use leaves::{Node, PackedTime};

pub trait Leaf {
    fn visit(&self, out: &mut Node) -> u8;
    fn fresh(&self) -> Root;
}

macro_rules! forward {
    ($ty:ty, $writer:ident) => {
        impl Leaf for $ty {
            fn visit(&self, out: &mut Node) -> u8 {
                leaves::$writer(self, out)
            }

            fn fresh(&self) -> Root {
                leaf()
            }
        }

        #[inline(never)]
        pub fn $writer(value: &$ty) -> &dyn Leaf {
            value
        }
    };
}

forward!(u8, byte);
forward!(u32, word);
forward!(u64, wide);
forward!([u8; 16], fixed16);
forward!([u8; 20], fixed20);
forward!([u8; 32], fixed32);
forward!(PackedTime, packed_time);
forward!((), empty);
forward!(String, text);
forward!(leaves::CachedRecord, record);
forward!(leaves::AlignedState, variant);
forward!(f64, real);
forward!(NaiveDate, date);
