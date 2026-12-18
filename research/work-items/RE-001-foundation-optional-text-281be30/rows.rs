// MIT. Comparison harness for Linux x86-64 node #115.
use serde::{
    __private229::de::{Content, ContentDeserializer},
    Deserialize,
};
use state_map::L1Map;
use std::hint::black_box;

// Model the observed signed capacity word and the two other words
// independently of the compiler's niche choice for Option<String>.
#[repr(C)]
struct Text {
    capacity: isize,
    ptr: *mut u8,
    len: usize,
}
impl From<Option<String>> for Text {
    fn from(value: Option<String>) -> Self {
        if let Some(s) = value {
            let (ptr, len, cap) = s.into_bytes().into_raw_parts();
            Self {
                capacity: cap as isize,
                ptr,
                len,
            }
        } else {
            Self {
                capacity: isize::MIN,
                ptr: std::ptr::null_mut(),
                len: 0,
            }
        }
    }
}
impl<'de> serde::Deserialize<'de> for Text {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Option::<String>::deserialize(d).map(Self::from)
    }
}
impl Drop for Text {
    #[inline]
    fn drop(&mut self) {
        if self.capacity > 0 {
            // A positive capacity comes exclusively from the owned byte vector above.
            unsafe {
                drop(Vec::from_raw_parts(
                    self.ptr,
                    self.len,
                    self.capacity as usize,
                ));
            }
        }
    }
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(transparent)]
struct Key(String);

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(transparent)]
struct Coin(String);

pub fn exercise_all(_: &[u8]) {
    macro_rules! run {
        ($value:ty) => {{
            type Map = L1Map<Key, $value>;
            let _ = black_box(Map::deserialize(
                ContentDeserializer::<serde_json::Error>::new(black_box(Content::Unit)),
            ));
            let _ = black_box(Map::deserialize(ContentDeserializer::<
                rmp_serde::decode::Error,
            >::new(black_box(Content::Unit))));
        }};
    }
    let _ = black_box(L1Map::<Coin, Text>::deserialize(ContentDeserializer::<
        serde_json::Error,
    >::new(black_box(
        Content::Unit,
    ))));
    run!(Text);
    run!(String);
    run!(Option<String>);
}
