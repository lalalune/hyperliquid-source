#![forbid(unsafe_code)]
use serde::Serialize;

mod amount {
    use serde::{Serialize, Serializer};
    #[inline(never)]
    pub fn format_amount(x: f64) -> String {
        format!("{x}")
    }
    #[derive(Clone, Copy)]
    pub struct Sz(pub f64);
    impl Serialize for Sz {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&format_amount(self.0))
        }
    }
}
use amount::Sz;

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum RawBookDiff {
    New {
        sz: Sz,
        #[serde(skip_serializing_if = "Option::is_none")]
        insert_before: Option<u64>,
    },
    Update { orig_sz: Sz, new_sz: Sz },
    Remove,
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;

struct Displayed(u64);
impl Serialize for Displayed {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
fn main() {
    use std::hint::black_box as keep;
    keep(RawBookDiff::serialize::<Json> as *const ());
    keep(serde_json::to_vec::<Displayed> as fn(&_) -> _);
    keep(serde_json::to_vec_pretty::<Displayed> as fn(&_) -> _);
    keep(Vec::<u8>::reserve as fn(&mut _, usize));
    keep(Vec::<u64>::reserve as fn(&mut _, usize));
}
