use node115_signed_action_four_field::{
    encode_action_record, encode_delayed_record, ContainerMode,
};
use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let (record, data) = input.split_at(104);
    let mut delayed = [0u8; 314];
    delayed[16..120].copy_from_slice(record);
    delayed[0x125] = 1;
    for mode in [ContainerMode::Map, ContainerMode::Array] {
        let direct = encode_action_record(b"!", mode, record, 4096, data);
        let nested = encode_delayed_record(mode, false, &delayed, 4096, data);
        assert_eq!(direct.is_some(), nested.is_some());
        for bytes in [direct, nested].into_iter().flatten() {
            io::stdout().write_all(&bytes).unwrap();
        }
    }
}
