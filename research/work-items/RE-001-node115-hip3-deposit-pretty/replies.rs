#![forbid(unsafe_code)]
use indexmap::IndexMap;
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct User([u8; 20]);
impl Serialize for User {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}
pub struct PairMap(IndexMap<User, u64>);
impl Serialize for PairMap {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self.0)
    }
}
#[derive(Serialize)]
pub struct Hip3BackstopLiquidatorState {
    user_to_deposit: PairMap,
}
type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
type Named<'a> = &'a mut rmp_serde::Serializer<
    &'a mut Vec<u8>,
    rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
>;
type Owned<'a> = &'a mut rmp_serde::Serializer<Vec<u8>>;
fn main() {
    use std::hint::black_box as keep;
    macro_rules! emit {
        ($t:ty) => {{
            keep(<$t>::serialize::<Json> as *const ());
            keep(<$t>::serialize::<Named> as *const ());
            keep(<$t>::serialize::<Owned> as *const ());
        }};
    }
    emit!(Hip3BackstopLiquidatorState);
    type Pretty<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    keep(<Pretty as serde::Serializer>::collect_seq::<&IndexMap<User, u64>> as *const ());
    keep(
        <<Pretty as serde::Serializer>::SerializeMap as serde::ser::SerializeMap>::serialize_key::<
            str,
        > as *const (),
    );
    keep(Hip3BackstopLiquidatorState::serialize::<Pretty> as *const ());
    keep(serde_json::to_vec_pretty::<PairMap> as *const ());
    keep(serde_json::to_vec_pretty::<(String, String)> as *const ());
    keep(Vec::<u8>::reserve as fn(&mut _, usize));
    keep(Vec::<u64>::reserve as fn(&mut _, usize));
}
