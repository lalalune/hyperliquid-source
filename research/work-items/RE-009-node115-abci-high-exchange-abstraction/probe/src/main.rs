#![forbid(unsafe_code)]
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

enum Abstraction {
    E,
    I,
    Z,
    U,
    P,
}
impl Serialize for Abstraction {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::E => s.serialize_unit_variant("Abstraction", 0, "e"),
            Self::I => s.serialize_unit_variant("Abstraction", 1, "i"),
            Self::Z => s.serialize_unit_variant("Abstraction", 2, "z"),
            Self::U => s.serialize_unit_variant("Abstraction", 3, "u"),
            Self::P => s.serialize_unit_variant("Abstraction", 4, "p"),
        }
    }
}

#[inline(never)]
fn abstraction<S: SerializeStruct>(s: &mut S, a: &Abstraction) -> Result<(), S::Error> {
    s.serialize_field("a", a)
}
struct Row(Abstraction);
impl Serialize for Row {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        black_box(Abstraction::serialize::<S> as *const ());
        let mut state = s.serialize_struct("Row", 1)?;
        abstraction(&mut state, &self.0)?;
        state.end()
    }
}
struct States(base_l1map::L1Map<u64, Row>);
impl Serialize for States {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter())
    }
}
fn main() {
    black_box(rmp_serde::to_vec_named::<States> as fn(&States) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_five_wire_tags() {
        use Abstraction::*;
        for (tag, value) in b"eizup".iter().zip([E, I, Z, U, P]) {
            let item = Row(value);
            assert_eq!(
                rmp_serde::to_vec_named(&item).unwrap(),
                [0x81, 0xa1, b'a', 0xa1, *tag]
            );
            assert_eq!(rmp_serde::to_vec(&item).unwrap(), [0x91, 0xa1, *tag]);
        }
    }

    #[test]
    fn sequence_and_buffer_agree() {
        let states = States(base_l1map::L1Map::Small([(1, Row(Abstraction::P))].into()));
        let mut bytes = Vec::new();
        states
            .serialize(&mut rmp_serde::Serializer::new(&mut bytes).with_struct_map())
            .unwrap();
        assert_eq!(bytes, b"\x91\x92\x01\x81\xa1a\xa1p");
        assert_eq!(rmp_serde::to_vec_named(&states).unwrap(), bytes);
    }
}
