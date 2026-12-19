pub mod at_40630d0 {
    use super::*;
    use std::mem::{offset_of, size_of};

    impl Default for UserAbstraction {
        fn default() -> Self { Self::Default }
    }
    #[derive(Deserialize, Default)]
    pub struct UserState {
        #[serde(default)] pub ln: u64,
        #[serde(default)] pub R: usize,
        #[serde(default)] pub C: i64,
        #[serde(default)] pub P: i64,
        #[serde(default)] pub t: Time,
        #[serde(default)] pub no: usize,
        #[serde(default)] pub f: bool,
        #[serde(default)] pub r: usize,
        #[serde(default)] pub a: UserAbstraction,
        #[serde(default)] pub s: Option<bool>,
    }

    const _: () = {
        assert!(size_of::<UserState>() == 64);
        assert!(!std::mem::needs_drop::<UserState>());
        assert!(offset_of!(UserState, ln) == 0);
        assert!(offset_of!(UserState, R) == 8);
        assert!(offset_of!(UserState, C) == 16);
        assert!(offset_of!(UserState, P) == 24);
        assert!(offset_of!(UserState, no) == 32);
        assert!(offset_of!(UserState, r) == 40);
        assert!(offset_of!(UserState, t) == 48);
        assert!(offset_of!(UserState, a) == 60);
        assert!(offset_of!(UserState, s) == 61);
        assert!(offset_of!(UserState, f) == 62);
    };
}

type Entry = (New<Hash<20>>, at_40630d0::UserState);
struct Entries;
impl<'de> serde::de::Visitor<'de> for Entries {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a sequence of user entries")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<(), A::Error> {
        std::hint::black_box(A::next_element::<Entry> as *const ());
        Ok(())
    }
}

#[no_mangle]
pub fn keep_entries(d: &mut super::Reader) -> Result<(), serde_json::Error> {
    serde::Deserializer::deserialize_seq(d, Entries)
}
