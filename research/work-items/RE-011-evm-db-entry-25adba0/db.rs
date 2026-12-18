// MIT. Only the empty database marker is modeled. The state is a call-context fixture.
#[derive(Serialize)]
pub struct EvmState {
    pub evm_db: EvmDb,
    pub block_hashes: Vec<[u64; 8]>,
}

fn keep_field() {
    use serde::ser::{SerializeMap, Serializer};
    type S<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
    type C<'a> = <S<'a> as Serializer>::SerializeMap;
    std::hint::black_box(<C<'static> as SerializeMap>::serialize_entry::<str, EvmDb> as *const ());
}
pub struct EvmDb;
#[inline(never)]
fn finish<C: serde::ser::SerializeStructVariant>(c: C) -> Result<C::Ok, C::Error> {
    c.end()
}
impl Serialize for EvmDb {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        finish(s.serialize_struct_variant("EvmDbSerde", 0, "NoEvmDb", 0)?)
    }
}

#[cfg(test)]
mod marker_tests {
    use super::*;

    #[test]
    fn empty_variant() {
        assert_eq!(
            serde_json::to_string_pretty(&EvmDb).unwrap(),
            "{\n  \"NoEvmDb\": {}\n}"
        );
    }

    #[test]
    fn entry_and_separator() {
        let state = EvmState {
            evm_db: EvmDb,
            block_hashes: vec![],
        };
        assert_eq!(
            serde_json::to_string_pretty(&state).unwrap(),
            "{\n  \"evm_db\": {\n    \"NoEvmDb\": {}\n  },\n  \"block_hashes\": []\n}"
        );
    }
}
