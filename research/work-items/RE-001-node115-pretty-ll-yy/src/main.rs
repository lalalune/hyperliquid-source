use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;
macro_rules! payload {
    ($name:ident,$word:ty,$len:literal) => {
        struct $name([$word; $len]);
        impl Serialize for $name {
            #[inline(never)]
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeStruct;
                let mut item = s.serialize_struct(stringify!($name), 1)?;
                item.serialize_field(stringify!($name), self.0.as_slice())?;
                item.end()
            }
        }
    };
}

payload!(Row0, u64, 2);

impl serde_json::ser::Tagged for Row0 {
    const TAG: &'static str = "LL";
}
#[allow(dead_code)]
enum Row1 {
    Data(Vec<u8>),
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    P,
    Q,
    R,
    S,
    T,
}
impl Serialize for Row1 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Data(x) => x.serialize(s),
            _ => s.serialize_unit(),
        }
    }
}

struct Optional(Option<Row1>);
impl Serialize for Optional {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            None => s.serialize_none(),
            Some(x) => x.serialize(s),
        }
    }
}
impl serde_json::ser::Tagged for Optional {
    const TAG: &'static str = "YY";
}
fn main() {
    black_box(serde_json::ser::emit_dynamic::<Row0> as *const ());
    black_box(serde_json::ser::emit_tag::<Optional> as *const ());
}

#[test]
fn tag_boundaries() {
    let mut out = Vec::new();
    serde_json::ser::emit_tag(
        &mut serde_json::Serializer::pretty(&mut out),
        &Optional(None),
    )
    .unwrap();
    assert_eq!(out, b"{\n  \"YY\": null\n}");
    out.clear();
    serde_json::ser::emit_tag(
        &mut serde_json::Serializer::pretty(&mut out),
        &Optional(Some(Row1::Data(vec![]))),
    )
    .unwrap();
    assert_eq!(out, b"{\n  \"YY\": []\n}");
    out.clear();
    serde_json::ser::emit_dynamic(
        &mut serde_json::Serializer::pretty(&mut out),
        "LL",
        &Row0([0, u64::MAX]),
    )
    .unwrap();
    assert_eq!(
        out,
        serde_json::to_vec_pretty(&serde_json::json!({"LL":{"Row0":[0,u64::MAX]}})).unwrap()
    );
}
