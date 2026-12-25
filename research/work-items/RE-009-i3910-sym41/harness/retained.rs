include!("lib.rs");

struct Key<const N: u8>;

impl<'de, const N: u8> serde::de::Visitor<'de> for Key<N> {
    type Value = u8;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("field identifier")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(if value.as_bytes() == [N] { N } else { u8::MAX })
    }
}

#[inline(never)]
fn name<const N: u8>(d: &mut Input<'_>) -> Result<u8, Error> {
    serde::Deserializer::deserialize_identifier(d, Key::<N>)
}

#[inline(never)]
pub fn keep_fields() {
    macro_rules! retain {
        ($($n:literal),*) => {
            $(std::hint::black_box(name::<$n> as *const ());)*
        };
    }
    retain!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9);
}
