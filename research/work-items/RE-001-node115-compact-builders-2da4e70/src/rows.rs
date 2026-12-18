extern crate small_map;
mod heap {
    #[global_allocator]
    static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

pub enum MarginMode {
    Normal,
    NoCross,
    StrictIsolated,
}
pub enum KeywordHint {
    DateTime,
    Date,
    String,
    ShortString,
    HlPerp,
    UInt,
    UDecimal,
}
pub struct Hint(pub KeywordHint);

macro_rules! constructor {
    ($name:ident, $v:ty) => {
        pub fn $name(pairs: Vec<(String, $v)>) -> Option<small_map::SmallMap<String, $v>> {
            small_map::build(pairs)
        }
    };
}

constructor!(nonzero, std::num::NonZeroU32);
constructor!(word, u64);
constructor!(plain, bool);
constructor!(byte, u8);
constructor!(mode, MarginMode);
constructor!(hint, KeywordHint);
constructor!(wrapped, Hint);
