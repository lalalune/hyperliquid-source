use serde::{__private229::ser::ContentSerializer, Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
struct AssetWire(u32);

#[derive(Serialize)]
struct Oid(u64);

struct Cancel {
    a: AssetWire,
    o: Oid,
}

impl Serialize for Cancel {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut out = s.serialize_struct("Cancel", 2)?;
        out.serialize_field("a", &self.a)?;
        out.serialize_field("o", &self.o)?;
        out.end()
    }
}

#[derive(Serialize)]
struct UnvalidatedCollection<T>(T);

#[derive(Serialize)]
struct UnvalidatedVec<T>(UnvalidatedCollection<Vec<T>>);

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

struct CancelAction {
    cancels: UnvalidatedVec<Cancel>,
    f: bool,
}

impl Serialize for CancelAction {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let len = 1 + if is_default(&self.f) { 0 } else { 1 };
        let mut out = s.serialize_struct("CancelAction", len)?;
        out.serialize_field("cancels", &self.cancels)?;
        #[cfg(generic)]
        let include_f = !is_default(&self.f);
        #[cfg(not(generic))]
        let include_f = self.f;
        if include_f {
            out.serialize_field("f", &self.f)?;
        } else {
            out.skip_field("f")?;
        }
        out.end()
    }
}

fn main() {
    macro_rules! keep {
        ($e:ty) => {{
            type S = ContentSerializer<$e>;
            black_box(S::serialize_newtype_variant::<CancelAction> as fn(_, _, _, _, _) -> _);
            black_box(S::serialize_newtype_struct::<Vec<Cancel>> as fn(_, _, _) -> _);
        }};
    }
    #[cfg(not(json_only))]
    keep!(rmp_serde::encode::Error);
    #[cfg(not(rmp_only))]
    keep!(serde_json::Error);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
