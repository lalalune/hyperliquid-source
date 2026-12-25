include!("fields.rs");

// Retain a monomorphized default Visitor::visit_seq method as a callable value.
// The ten witnesses stand in for ten different field types, in no nominal order.
struct Retain<const N: u8>;

impl<'de, const N: u8> serde::de::Visitor<'de> for Retain<N> {
    type Value = u8;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sequence")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, seq: A) -> Result<u8, A::Error> {
        let visit = std::hint::black_box(
            <Key<N> as serde::de::Visitor>::visit_seq::<A> as fn(Key<N>, A) -> _,
        );
        visit(Key::<N>, seq)
    }
}

#[inline(never)]
fn names<const N: u8>(d: &mut Input<'_>) -> Result<u8, Error> {
    serde::Deserializer::deserialize_seq(d, Retain::<N>)
}

pub fn keep_names() {
    macro_rules! retain {
        ($($n:literal),*) => {
            $(std::hint::black_box(names::<$n> as *const ());)*
        };
    }
    retain!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9);
}
