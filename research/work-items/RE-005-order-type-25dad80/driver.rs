use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Extracted verbatim by build.sh from the repository's MIT action serializer.
include!("types.rs");

type Owned = rmp_serde::Serializer<Vec<u8>>;
type Borrowed<'a> = rmp_serde::Serializer<&'a mut Vec<u8>>;

fn main() {
    #[cfg(borrowed)]
    {
        black_box(
            <&mut Borrowed as serde::Serializer>::serialize_struct_variant
                as fn(_, _, _, _, _) -> _,
        );
        black_box(
            <&mut Borrowed as serde::Serializer>::serialize_newtype_variant::<Trigger>
                as fn(_, _, _, _, _) -> _,
        );
    }
    macro_rules! retain {
        ($ty:ty, $writer:ty) => {
            black_box(<$ty>::serialize::<&mut $writer> as fn(_, _) -> _);
        };
    }
    retain!(OrderTypeWire, Owned);
    retain!(OrderTypeWire, Borrowed);
    retain!(Trigger, Owned);
    retain!(Tif, Owned);
    retain!(Tif, Borrowed);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
