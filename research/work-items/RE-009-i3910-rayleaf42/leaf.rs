// MIT. Model the ordinary two-method vtable with cross-crate calls.
use construct::{fresh, Root};
use leaves::{Node, PackedTime};

pub trait Leaf {
    fn visit(&self, out: &mut Node) -> u8;
    fn create(&self) -> Root;
}

macro_rules! candidate {
    ($symbol:ident, $data:ty, $emit:ident) => {
        #[repr(transparent)]
        pub struct $symbol($data);

        impl Leaf for $symbol {
            fn visit(&self, out: &mut Node) -> u8 {
                leaves::$emit(&self.0, out)
            }
            fn create(&self) -> Root {
                fresh()
            }
        }

        #[export_name = concat!("witness_", stringify!($emit))]
        pub fn $emit(x: &$symbol) -> &dyn Leaf {
            x
        }
    };
}
candidate!(Stamp, PackedTime, packed_time);
candidate!(Wide, u64, wide);
candidate!(Real, f64, real);
candidate!(Key, [u8; 20], fixed20);
candidate!(Digest, [u8; 32], fixed32);
candidate!(Flag, u8, byte);
candidate!(Label, String, text);
candidate!(Nothing, (), empty);
candidate!(Record, leaves::CachedRecord, record);
candidate!(Index, usize, index);
candidate!(Signed, i64, signed);
candidate!(Nonzero, std::num::NonZeroU64, nonzero);
candidate!(Digest8, leaves::Digest8, digest);
