//! MessagePack slice input and its byte-sequence fallback, restricted to Action.
use node115_alt_trading_action_deserialize::Action;
use rmp_serde::decode::Error;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn message(input: &[u8]) -> Result<Action, Error> {
    rmp_serde::from_slice(input)
}

fn element(input: u8) -> Result<Action, Error> {
    serde::Deserialize::deserialize(ActionByte(input))
}

fn main() {
    black_box(message as fn(_) -> _);
    black_box(element as fn(_) -> _);
}

// A single unsigned byte cannot supply the map or sequence expected by
// TaggedContentVisitor. Outline the default visit_u8 -> visit_u64 error
// with the byte before the visitor. This is specific to this visitor.
struct ActionByte(u8);
impl<'de> serde::Deserializer<'de> for ActionByte {
    type Error = Error;

    #[inline(never)]
    fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        Err(serde::de::Error::invalid_type(
            serde::de::Unexpected::Unsigned(self.0.into()),
            &visitor,
        ))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf option
        unit unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
}
