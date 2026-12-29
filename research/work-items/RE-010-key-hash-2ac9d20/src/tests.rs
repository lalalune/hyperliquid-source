use super::*;
use std::mem::{offset_of, size_of};
use std::ptr::from_ref;

fn state(mode: u32) -> State {
    State {
        mode,
        keys: RandomState::new(),
    }
}

fn key(bytes: Option<&[u8]>) -> Key<'_> {
    match bytes {
        None => Key::Code(0),
        Some(data) => Key::Bytes(NonZeroUsize::MIN, data),
    }
}

// Construct the complete input independently and hash it in one write.
// Use the same random keys as target_fn without inspecting private fields.
fn sip_index(state: &State, tag: u64, payload: &[u8]) -> usize {
    let mut message = tag.to_le_bytes().to_vec();
    message.extend_from_slice(payload);
    let mut hasher = state.keys.build_hasher();
    hasher.write(&message);
    (hasher.finish() % 32768) as usize
}

#[test]
fn state_and_payload_offsets() {
    assert_eq!(offset_of!(State, mode), 0);
    assert_eq!(offset_of!(State, keys), 8);
    assert_eq!(size_of::<RandomState>(), 16);
    assert_eq!(size_of::<State>(), 24);
    assert_eq!(size_of::<Key>(), 24);
    assert_eq!(size_of::<&[u8]>(), 16);

    let absent = Key::Code(255);
    let Key::Code(code) = &absent else {
        unreachable!()
    };
    assert_eq!(from_ref(code).addr() - from_ref(&absent).addr(), 8);

    let present = key(Some(b"abc"));
    let Key::Bytes(marker, slice) = &present else {
        unreachable!()
    };
    assert_eq!(from_ref(marker).addr(), from_ref(&present).addr());
    assert_eq!(from_ref(slice).addr() - from_ref(&present).addr(), 8);
}

#[test]
fn fnv_none_and_some_empty_have_different_encodings() {
    let s = state(0);
    assert_eq!(target_fn(&s, &key(None)), 0x6465);
    assert_eq!(target_fn(&s, &key(Some(b""))), 0x6fa4);
}

#[test]
fn fnv_fallback_byte_is_zero_extended_to_a_word() {
    let s = state(1);
    for (code, index) in [(1, 0x1a44), (128, 0x53e5), (255, 0x247a)] {
        assert_eq!(target_fn(&s, &Key::Code(code)), index);
    }
}

#[test]
fn fnv_short_payload_includes_nuls_and_high_bytes() {
    let s = state(0);
    assert_eq!(target_fn(&s, &key(Some(b"a"))), 0x6bbf);
    assert_eq!(target_fn(&s, &key(Some(&[255, 0, 128]))), 0x5249);
}

#[test]
fn fnv_full_words_and_tail() {
    let s = state(1);
    let data: Vec<_> = (0..32).collect();
    for (len, index) in [(8, 0x0934), (19, 0x0e5f), (32, 0x2be4)] {
        assert_eq!(target_fn(&s, &key(Some(&data[..len]))), index);
    }
}

#[test]
fn fnv_compares_the_entire_mode_word() {
    for mode in [0, 1, 3, 0x102, 0x8000_0002, u32::MAX] {
        assert_eq!(target_fn(&state(mode), &key(Some(b"a"))), 0x6bbf);
    }
}

#[test]
fn sip_none_and_some_empty_match_their_own_streams() {
    let s = state(2);
    assert_eq!(target_fn(&s, &key(None)), sip_index(&s, 0, &[0; 8]));
    assert_eq!(target_fn(&s, &key(Some(b""))), sip_index(&s, 1, &[]));
}

#[test]
fn sip_all_fallback_bytes() {
    let s = state(2);
    for code in 0..=255 {
        let expected = sip_index(&s, 0, &u64::from(code).to_le_bytes());
        assert_eq!(target_fn(&s, &Key::Code(code)), expected);
    }
}

#[test]
fn sip_short_binary_payloads_have_no_terminator() {
    let s = state(2);
    let data = [0, 255, 1, 0, 128, 7, 0];
    for len in 1..=7 {
        let bytes = &data[..len];
        assert_eq!(target_fn(&s, &key(Some(bytes))), sip_index(&s, 1, bytes));
    }
}

#[test]
fn sip_whole_words_and_every_tail_across_length_wrap() {
    let s = state(2);
    let data: Vec<_> = (0..=255).cycle().take(272).collect();
    for len in (8..=31).chain(240..=272) {
        let bytes = &data[..len];
        assert_eq!(target_fn(&s, &key(Some(bytes))), sip_index(&s, 1, bytes));
    }
}

#[test]
fn nonzero_marker_value_is_ignored_by_both_hashers() {
    for mode in [0, 2] {
        let s = state(mode);
        let bytes = b"same bytes";
        let other = Key::Bytes(NonZeroUsize::MAX, bytes);
        assert_eq!(target_fn(&s, &key(Some(bytes))), target_fn(&s, &other));
    }
}

#[test]
fn fnv_every_remainder_before_the_unrolled_loop() {
    let s = state(0);
    let data: Vec<_> = (0..40).map(|i| (i * 79) as u8).collect();
    for len in 0..=data.len() {
        // Only the low 15 bits survive. Reduce the basis and prime first
        // so each reference multiplication fits in an ordinary u32.
        let index = 1u64
            .to_le_bytes()
            .iter()
            .chain(&data[..len])
            .fold(0x2325u32, |h, &b| ((h ^ u32::from(b)) * 435) % 32768);
        assert_eq!(target_fn(&s, &key(Some(&data[..len]))), index as usize);
    }
}
