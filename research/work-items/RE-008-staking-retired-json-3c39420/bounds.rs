include!("probe.rs");

fn main() {
    assert_eq!(std::mem::size_of::<RetiredSigner>(), 32);
    assert_eq!(std::mem::offset_of!(RetiredSigner, validator), 8);
    assert_eq!(std::mem::offset_of!(RetiredSigner, last_epoch_round), 0);
    let mut count = 0;
    for bytes in [[0; 20], [255; 20], std::array::from_fn(|i| i as u8)] {
        let hex: String = bytes.iter().map(|x| format!("{x:02x}")).collect();
        for n in [0, 9, 10, 99, 100, 9999, 10000, u64::MAX] {
            let row = RetiredSigner {
                validator: Validator(bytes),
                last_epoch_round: Round(n),
            };
            let expected =
                format!("{{\n  \"validator\": \"0x{hex}\",\n  \"last_epoch_round\": {n}\n}}");
            for cap in [0, 1, expected.len() - 1, expected.len(), 256] {
                let mut out = Vec::with_capacity(cap);
                write_retired(&row, &mut serde_json::Serializer::pretty(&mut out)).unwrap();
                assert_eq!(out, expected.as_bytes());
                count += 1;
            }
        }
    }
    assert_eq!(count, 120);
}
