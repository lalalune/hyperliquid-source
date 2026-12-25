use node115_hip3_disabled_record::{DisabledState, Metadata, Mode};

#[test]
fn dispatch_boundaries() {
    let main = (1u64 << 63).to_le_bytes();
    for n in 0..8 {
        assert!(Metadata::from_native_prefix(&main[..n]).is_none());
    }
    let m = Metadata::from_native_prefix(&main).unwrap();
    assert_eq!(&m.header(Mode::Map), b"\x81\xa4Main\x84");
    assert_eq!(&m.header(Mode::Array), b"\x81\xa4Main\x94");
    let mut bytes = [0; 0xf2];
    bytes[0xd8] = 16;
    bytes[0xe4] = 16;
    bytes[0xf0] = 2;
    for n in 8..bytes.len() {
        assert!(Metadata::from_native_prefix(&bytes[..n]).is_none());
    }
    for bit in 0..64 {
        bytes[..8].copy_from_slice(&((1u64 << 63) ^ (1u64 << bit)).to_le_bytes());
        assert!(
            matches!(Metadata::from_native_prefix(&bytes),Some(Metadata::Hip3 {state,..}) if state.disabled_state==DisabledState::ValidatorDisabled)
        );
    }
    bytes[0xf0] = 4;
    assert!(Metadata::from_native_prefix(&bytes).is_none());
    bytes[..8].copy_from_slice(&main);
    assert!(matches!(
        Metadata::from_native_prefix(&bytes),
        Some(Metadata::Main)
    ));
}
