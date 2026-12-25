#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn load(bytes: &[u8]) -> Result<Vec<row::DelayedAction>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}
fn parse(text: &str) -> serde_json::Result<Vec<row::DelayedAction>> {
    serde_json::from_str(text)
}
fn main() {
    std::hint::black_box(load as fn(_) -> _);
    #[cfg(not(scalar_inline))]
    std::hint::black_box(parse as fn(_) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(not(scalar_inline))]
    fn delayed_byte_fallback() {
        // An array of one row, whose row encoding is MessagePack bin8.
        // A byte here is a scalar, not a byte vector containing an address.
        let err = load(&[0x91, 0xc4, 0]).err().unwrap().to_string();
        assert!(
            err.contains("invalid length 0")
                && err.contains("struct DelayedAction with 6 elements"),
            "{err}"
        );
        for first in [0, 1, 255] {
            let err = load(&[0x91, 0xc4, 1, first]).err().unwrap().to_string();
            assert!(
                err.contains("invalid type") && err.contains("integer"),
                "{err}"
            );
        }
        assert!(load(&[0x91, 0xc4, 1]).is_err());
        assert!(load(&[0x90]).unwrap().is_empty());
    }
    #[test]
    fn scalar_is_not_id_or_broadcaster() {
        use serde::de::value::U8Deserializer;
        use serde::Deserialize;
        type Byte = U8Deserializer<rmp_serde::decode::Error>;
        for n in [0, 1, 255] {
            let id = row::DelayedActionId::deserialize(Byte::new(n))
                .err()
                .unwrap()
                .to_string();
            let sender = row::DelayedActionBroadcaster::deserialize(Byte::new(n))
                .err()
                .unwrap()
                .to_string();
            assert!(id.contains("expected struct DelayedActionId"), "{id}");
            assert!(
                sender.contains("expected enum DelayedActionBroadcaster"),
                "{sender}"
            );
        }
    }
}
