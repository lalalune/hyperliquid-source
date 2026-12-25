//! Exchange slot 36 in #115. The binary and fixture evidence is recorded in
//! RE-009-i3910-reserventl44. All input here is synthetic.
use node115_abci::state::{
    named_checkpoint_typed::decode_named_checkpoint,
    state_file::read_state_file,
    state_guards::GuardError,
    state_scalars::{ScalarError, Unexpected},
    state_trackers::{Spot, Trackers},
    state_vaults::Ntl,
};

const ALTERNATE: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-named-checkpoint/alternate.rmp"
);

fn accumulator(amount: &[u8]) -> Vec<u8> {
    // One map row. The map key (5) and inner Spot (10) are independent.
    // The four fields are Spot, order_ntl, max_px and a five-element EMA.
    [
        &[0x81, 5, 0x94, 10][..],
        amount,
        &[1, 0x95, 0, 0, 0, 0xc0, 0],
    ]
    .concat()
}

#[test]
fn reserve_amount_uses_the_vault_ntl_type_and_consumes_the_whole_row() {
    for (input, expected) in [
        (&[0][..], 0),
        (&[0xd0, 5], 5),
        (&[0x91, 5], 5),
        (&[0x92, 5, 6], 5),
        (&[0xcf, 255, 255, 255, 255, 255, 255, 255, 255], u64::MAX),
    ] {
        let bytes = accumulator(input);
        let mut trackers = Trackers::default();
        assert_eq!(trackers.set(36, &bytes), Ok(bytes.len()));
        let rows = trackers.reserve_accumulators.unwrap();
        let row = &rows[&Spot(5)];
        assert_eq!(row.spot, Spot(10));
        let Ntl(value) = row.order_ntl;
        assert_eq!(value, expected);
        assert_eq!(row.max_px.0, 1f64.to_bits());
    }
}

#[test]
fn reserve_rejects_a_bare_negative_differently_from_a_negative_array_member() {
    use ScalarError::{
        InvalidLength, InvalidType, InvalidValue, LengthMismatch, Marker, NtlNegative,
    };

    let mut trackers = Trackers::default();
    trackers.set(36, &accumulator(&[5])).unwrap();
    let original = trackers.clone();
    for (input, error) in [
        (&[0xff][..], NtlNegative(-1)),
        (&[0xd0, 0x80], NtlNegative(-128)),
        (&[0x91, 0xff], InvalidValue(Unexpected::Signed(-1))),
        (&[0x90], InvalidLength(0)),
        (&[0x92, 5, 0xc1], Marker(0xc1)),
        (&[0x93, 5, 1, 0xc0], LengthMismatch(2)),
        (&[0x91, 0x90], Marker(0x90)),
        (&[0xc4, 1, 1], InvalidType(Unexpected::Bytes)),
        (&[0xc0], InvalidType(Unexpected::Unit)),
    ] {
        assert_eq!(
            trackers.set(36, &accumulator(input)),
            Err(GuardError::Scalar(error)),
            "{input:02x?}"
        );
        assert_eq!(trackers, original);
    }
}

#[test]
fn named_reserve_writer_uses_the_shortest_unsigned_encoding() {
    // The #115 alternate replay emits one row with key 0 and order_ntl 0.
    let mut checkpoint = decode_named_checkpoint(ALTERNATE).unwrap();
    let prefix = b"\x91\x92\x00\x84\xa4spot\x00\xa9order_ntl";
    let original = read_state_file(ALTERNATE).unwrap().exchange.fields[36].unwrap();
    let tail = original
        .strip_prefix(prefix)
        .unwrap()
        .strip_prefix(&[0])
        .unwrap();
    assert!(tail.starts_with(b"\xa6max_px"));
    for (amount, encoded) in [
        (0, &[0][..]),
        (127, &[127]),
        (128, &[0xcc, 128]),
        (255, &[0xcc, 255]),
        (256, &[0xcd, 1, 0]),
        (65535, &[0xcd, 255, 255]),
        (65536, &[0xce, 0, 1, 0, 0]),
        (u32::MAX as u64, &[0xce, 255, 255, 255, 255]),
        (1 << 32, &[0xcf, 0, 0, 0, 1, 0, 0, 0, 0]),
        (u64::MAX, &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
    ] {
        let rows = checkpoint.trackers.reserve_accumulators.as_mut().unwrap();
        rows.get_mut(&Spot(0)).unwrap().order_ntl = Ntl(amount);
        let bytes = checkpoint.encode().unwrap();
        let actual = read_state_file(&bytes).unwrap().exchange.fields[36].unwrap();
        assert_eq!(actual, [prefix.as_slice(), encoded, tail].concat());
        assert_eq!(decode_named_checkpoint(&bytes).unwrap(), checkpoint);
    }
}
