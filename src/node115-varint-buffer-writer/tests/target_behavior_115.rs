//! Node #115 target-grounded and adversarial tests for `node115-varint-buffer-writer`
//! (`0x5822910..0x5822b90`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_varint_buffer_writer::write_u64;

#[test]
fn encodes_every_varint_width_boundary_minimally() {
    let cases: &[(u64, &[u8])] = &[
        (0, &[0]),
        (1, &[1]),
        (250, &[250]),
        (251, &[251, 251, 0]),
        (255, &[251, 255, 0]),
        (256, &[251, 0, 1]),
        (65_535, &[251, 0xff, 0xff]),
        (65_536, &[252, 0, 0, 1, 0]),
        (u32::MAX as u64, &[252, 0xff, 0xff, 0xff, 0xff]),
        ((u32::MAX as u64) + 1, &[253, 0, 0, 0, 0, 1, 0, 0, 0]),
        (u64::MAX, &[253, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
    ];

    for &(value, expected) in cases {
        let mut buf = Vec::new();
        write_u64(&mut buf, value).expect("write_u64");
        assert_eq!(buf, expected, "value={value}");
    }
}

#[test]
fn preserves_existing_prefix_bytes_and_appends_sequences() {
    let mut buf = vec![0xde, 0xad, 0xbe, 0xef];
    let values = [0u64, 250, 251, 65_535, 65_536, u32::MAX as u64, u64::MAX];
    for &v in &values {
        write_u64(&mut buf, v).expect("append");
    }
    assert_eq!(&buf[..4], &[0xde, 0xad, 0xbe, 0xef]);

    // Decode back using the #115 minimal varint wire format.
    let mut cursor = &buf[4..];
    let mut decoded = Vec::new();
    while let Some((&marker, rest)) = cursor.split_first() {
        let (val, next) = match marker {
            0..=250 => (u64::from(marker), rest),
            251 => {
                let v = u16::from_le_bytes(rest[..2].try_into().unwrap());
                (u64::from(v), &rest[2..])
            }
            252 => {
                let v = u32::from_le_bytes(rest[..4].try_into().unwrap());
                (u64::from(v), &rest[4..])
            }
            253 => {
                let v = u64::from_le_bytes(rest[..8].try_into().unwrap());
                (v, &rest[8..])
            }
            other => panic!("unexpected marker {other}"),
        };
        decoded.push(val);
        cursor = next;
    }
    assert_eq!(decoded, values);
}

#[test]
fn exact_capacity_buffer_writes_without_extra_reallocation() {
    let mut buf = Vec::with_capacity(9);
    let ptr = buf.as_ptr();
    write_u64(&mut buf, u64::MAX).expect("exact-fit write");
    assert_eq!(buf.len(), 9);
    assert_eq!(buf.capacity(), 9);
    assert_eq!(buf.as_ptr(), ptr);
}
