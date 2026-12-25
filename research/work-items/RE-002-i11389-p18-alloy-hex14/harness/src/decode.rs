use crate::tail::Tail;
use serde::de::DeserializeOwned;
use std::hint::black_box;

fn both<T: Both>() {
    let raw = black_box(b"[]".as_slice());
    #[cfg(feature = "pack-slice")]
    let _ = black_box(rmp_serde::from_slice::<T>(raw).is_ok());
    #[cfg(feature = "pack-read")]
    let _ = black_box(rmp_serde::from_read::<_, T>(raw).is_ok());
    #[cfg(feature = "json-slice")]
    let _ = black_box(serde_json::from_slice::<T>(raw).is_ok());
    #[cfg(feature = "json-str")]
    let _ = black_box(serde_json::from_str::<T>("[]").is_ok());
    #[cfg(feature = "json-value")]
    let _ = black_box(serde_json::from_value::<T>(black_box(serde_json::Value::Null)).is_ok());
    let _ = raw;
}
/// Leading values followed by ignored fields, for several leading types.
pub fn tails() {
    fn one<T: DeserializeOwned>(raw: &[u8]) {
        #[cfg(feature = "pack-slice")]
        let _ = black_box(rmp_serde::from_slice::<Tail<T>>(raw).is_ok());
        #[cfg(feature = "json-slice")]
        let _ = black_box(serde_json::from_slice::<Tail<T>>(raw).is_ok());
        #[cfg(feature = "json-str")]
        let _ = black_box(serde_json::from_str::<Tail<T>>("[]").is_ok());
        let _ = raw;
    }
    let raw = black_box(b"[]".as_slice());
    one::<u64>(raw);
    one::<String>(raw);
    one::<alloy_primitives::U256>(raw);
    one::<alloy_primitives::B256>(raw);
}
include!("cases.rs");
