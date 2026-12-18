// MIT. The block hash field is a 64-byte-row fixture for a separate entry call.
#[derive(Serialize)]
pub struct EvmState {
    pub evm_db: EvmDb,
    pub block_hashes: Vec<[u64; 8]>,
}
pub struct EvmDb;
impl Serialize for EvmDb {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let marker = EvmDbSerde::NoEvmDb {};
        marker.serialize(s)
    }
}
pub enum EvmDbSerde {
    NoEvmDb {},
}
impl Serialize for EvmDbSerde {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        std::hint::black_box(self);
        use serde::ser::SerializeStructVariant;
        s.serialize_struct_variant("EvmDbSerde", 0, "NoEvmDb", 0)?
            .end()
    }
}
fn keep_field() {
    use serde::ser::{SerializeMap, Serializer};
    type S<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
    type C<'a> = <S<'a> as Serializer>::SerializeMap;
    std::hint::black_box(EvmDbSerde::serialize::<S<'static>> as *const ());
    std::hint::black_box(EvmState::serialize::<S<'static>> as *const ());
    std::hint::black_box(
        <C<'static> as SerializeMap>::serialize_entry::<str, Vec<[u64; 8]>> as *const (),
    );
}
#[cfg(test)]
mod state_tests {
    use super::*;
    fn state() -> EvmState {
        EvmState {
            evm_db: EvmDb,
            block_hashes: vec![],
        }
    }
    #[test]
    fn empty() {
        assert_eq!(std::mem::size_of::<EvmDbSerde>(), 0);
        assert_eq!(std::mem::offset_of!(EvmState, block_hashes), 0);
        assert_eq!(
            serde_json::to_string_pretty(&state()).unwrap(),
            "{\n  \"evm_db\": {\n    \"NoEvmDb\": {}\n  },\n  \"block_hashes\": []\n}"
        );
    }
    #[test]
    fn nested() {
        let mut bytes = Vec::with_capacity(1);
        let formatter = serde_json::ser::PrettyFormatter::with_indent(b"\t");
        let mut writer = serde_json::Serializer::with_formatter(&mut bytes, formatter);
        [state()].serialize(&mut writer).unwrap();
        assert_eq!(bytes,b"[\n\t{\n\t\t\"evm_db\": {\n\t\t\t\"NoEvmDb\": {}\n\t\t},\n\t\t\"block_hashes\": []\n\t}\n]");
    }
    #[test]
    fn write_error() {
        let mut buf = [0; 22];
        assert!(serde_json::to_writer_pretty(&mut buf[..], &state())
            .unwrap_err()
            .is_io());
    }
}
