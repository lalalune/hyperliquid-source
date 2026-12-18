use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;
macro_rules! row {
    ($name:ident,$tag:literal,$ty:ty) => {
        struct $name($ty);
        impl Serialize for $name {
            #[inline(always)]
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                match self.0 {
                    Some(x) => s.serialize_u64(x),
                    None => s.serialize_none(),
                }
            }
        }
        impl serde_json::ser::Tagged for $name {
            const TAG: &'static str = $tag;
        }
    };
}
row!(Nnn, "nnn", Option<u64>);
row!(Q, "Q", Option<u64>);
fn main() {
    black_box(serde_json::ser::emit_tag::<Nnn> as *const ());
    black_box(serde_json::ser::emit_tag::<Q> as *const ());
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn option_boundaries() {
        for number in [None, Some(0), Some(9), Some(10), Some(u64::MAX)] {
            let mut bytes = Vec::new();
            serde_json::ser::emit_tag(&mut serde_json::Serializer::pretty(&mut bytes), Nnn(number));
            assert_eq!(
                bytes,
                serde_json::to_vec_pretty(&serde_json::json!({"nnn":number})).unwrap()
            );
            bytes.clear();
            serde_json::ser::emit_tag(&mut serde_json::Serializer::pretty(&mut bytes), Q(number));
            assert_eq!(
                bytes,
                serde_json::to_vec_pretty(&serde_json::json!({"Q":number})).unwrap()
            );
        }
    }
}
