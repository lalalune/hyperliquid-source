use serde::{__private229::ser::ContentSerializer, Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
struct Token(u64);
struct Unvalidated<T>(T);

#[inline(never)]
fn token<S: Serializer>(value: u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_newtype_struct("Unvalidated", &Token(value))
}

impl Serialize for Unvalidated<Token> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        token(self.0.0, serializer)
    }
}

struct Pair([Unvalidated<Token>; 2]);

impl Serialize for Pair {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut t = serializer.serialize_tuple(2)?;
        #[cfg(explicit)]
        {
            t.serialize_element(&self.0[0])?;
            t.serialize_element(&self.0[1])?;
        }
        #[cfg(not(explicit))]
        for elem in &self.0 {
            t.serialize_element(elem)?;
        }
        t.end()
    }
}

fn main() {
    macro_rules! keep {
        ($e:ty) => {{
            type S = ContentSerializer<$e>;
            black_box(S::serialize_newtype_struct::<Pair> as fn(_, _, _) -> _);
        }};
    }
    keep!(rmp_serde::encode::Error);
    keep!(serde_json::Error);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
