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
payload!(Row1, u64, 2);
payload!(Row2, u64, 2);
payload!(Row3, u64, 2);
payload!(Row4, u64, 2);
payload!(Row5, u64, 2);
payload!(Row6, u64, 2);
payload!(Row7, u64, 2);
struct Row8([u64; 2]);
#[inline(never)]
fn write_x<S: Serializer>(s: S, row: &Row8) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct;
    let mut item = s.serialize_struct("Row8", 1)?;
    item.serialize_field("Row8", row.0.as_slice())?;
    item.end()
}
impl Serialize for Row8 {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_x(s, self)
    }
}
payload!(Row9, u64, 2);
impl serde_json::ser::Tagged for Row0 {
    const TAG: &'static str = "BB";
}
impl serde_json::ser::Tagged for Row1 {
    const TAG: &'static str = "PP";
}
impl serde_json::ser::Tagged for Row2 {
    const TAG: &'static str = "DD";
}
impl serde_json::ser::Tagged for Row3 {
    const TAG: &'static str = "JJ";
}
impl serde_json::ser::Tagged for Row4 {
    const TAG: &'static str = "g";
}
impl serde_json::ser::Tagged for Row5 {
    const TAG: &'static str = "fff";
}
impl serde_json::ser::Tagged for Row6 {
    const TAG: &'static str = "J";
}
impl serde_json::ser::Tagged for Row7 {
    const TAG: &'static str = "H";
}
impl serde_json::ser::Tagged for Row8 {
    const TAG: &'static str = "x";
}
impl serde_json::ser::Tagged for Row9 {
    const TAG: &'static str = "QQ";
}
fn main() {
    black_box(serde_json::ser::emit_tag::<Row0> as *const ());
    black_box(serde_json::ser::emit_tag::<Row1> as *const ());
    black_box(serde_json::ser::emit_tag::<Row2> as *const ());
    black_box(serde_json::ser::emit_tag::<Row3> as *const ());
    black_box(serde_json::ser::emit_tag::<Row4> as *const ());
    black_box(serde_json::ser::emit_tag::<Row5> as *const ());
    black_box(serde_json::ser::emit_tag::<Row6> as *const ());
    black_box(serde_json::ser::emit_tag::<Row7> as *const ());
    black_box(serde_json::ser::emit_tag::<Row8> as *const ());
    black_box(serde_json::ser::emit_tag::<Row9> as *const ());
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn variant_names_and_boundaries() {
        macro_rules! check {
            ($t:ident, $key:literal) => {{
                let mut buf = Vec::new();
                let row = $t([0,u64::MAX]);
                serde_json::ser::emit_tag(&mut serde_json::Serializer::pretty(&mut buf), &row).unwrap();
                let parsed: serde_json::Value = serde_json::from_slice(&buf).unwrap();
                assert_eq!(parsed,serde_json::json!({$key:{(stringify!($t)):[0,u64::MAX]}}));
                assert_eq!(serde_json::to_vec_pretty(&parsed).unwrap(),buf);
            }}
        }
        check!(Row0, "BB");
        check!(Row1, "PP");
        check!(Row2, "DD");
        check!(Row3, "JJ");
        check!(Row4, "g");
        check!(Row5, "fff");
        check!(Row6, "J");
        check!(Row7, "H");
        check!(Row8, "x");
        check!(Row9, "QQ");
    }
}
