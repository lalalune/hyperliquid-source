use serde::{Serialize, Serializer};
struct Destination([u8; 20]);
impl Serialize for Destination {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}
struct Request {
    to: Option<Destination>,
}
impl Serialize for Request {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("Request", 1)?;
        field(&mut st, &self.to)?;
        st.end()
    }
}
#[inline(never)]
fn field<S: serde::ser::SerializeStruct>(
    s: &mut S,
    t: &Option<Destination>,
) -> Result<(), S::Error> {
    s.serialize_field("to", t)
}
fn main() {
    let x = std::hint::black_box(Request { to: None });
    let _ = std::hint::black_box(rmp_serde::to_vec(&x));
    let _ = std::hint::black_box(rmp_serde::to_vec_named(&x));
}
