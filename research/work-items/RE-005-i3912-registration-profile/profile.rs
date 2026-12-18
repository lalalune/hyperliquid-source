use serde::{Serialize, Serializer};
use std::hint::black_box;
mod hex;
mod bytes {
    use serde::{Serialize, Serializer};
    pub struct H160(pub [u8; 20]);
    impl Serialize for H160 {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            crate::hex::serialize_raw(&mut [0; 42], &self.0, s)
        }
    }
}
mod types {
    use serde::Serialize;
    #[derive(Serialize)]
    pub struct Address(pub crate::bytes::H160);
}
mod unvalidated {
    use serde::Serialize;
    #[derive(Serialize)]
    pub struct Unvalidated<T>(T);
    #[derive(Serialize)]
    #[serde(transparent)]
    pub struct UnvalidatedString(String);
}
mod validator;
struct Named(&'static str, bytes::H160);
impl Serialize for Named {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct(self.0, &self.1)
    }
}
fn write<T: Serialize>(
    x: &T,
    s: &mut rmp_serde::Serializer<Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    x.serialize(s)
}
fn main() {
    black_box(write::<validator::CValidatorProfile> as fn(_, _) -> _);
    black_box(write::<validator::CValidatorAction> as fn(_, _) -> _);
    black_box(write::<Named> as fn(_, _) -> _);
    black_box(write::<Vec<validator::CValidatorProfile>> as fn(_, _) -> _);
    black_box(write::<(u64, String, bool)> as fn(_, _) -> _);
    let mut words: Vec<u64> = black_box(Vec::new());
    words.reserve(black_box(10));
    black_box(words);
    let mut z: Vec<()> = black_box(Vec::new());
    z.reserve(black_box(12));
    black_box(z);
    let mut large: Vec<[u8; 1025]> = black_box(Vec::new());
    large.reserve(black_box(2));
    black_box(large);
}
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
