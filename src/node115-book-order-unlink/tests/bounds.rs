use node115_book_order_unlink::{unlink, ELEMENT_STRIDE, UnlinkStop};

#[test]
fn short_level_and_over_cap_events_do_not_panic_or_bypass_guards() {
    let mut elem = [0u8; ELEMENT_STRIDE];
    elem[0..8].copy_from_slice(&4u64.to_le_bytes());
    let mut elements = vec![elem];
    let original = elements.clone();
    let mut counter = 2u64;
    let mut head = 5u64;
    let mut quantity = 20u64;
    let mut short_level = [0u8; 0x7f];

    let stop = unlink(
        &mut elements,
        &mut counter,
        &mut head,
        0,
        0,
        &mut quantity,
        Some(&mut short_level),
        0,
        4,
    );
    assert_eq!(stop, UnlinkStop::ShortLevel);
    assert_eq!(elements, original);
    assert_eq!((counter, head, quantity), (2, 5, 20));
    assert_eq!(short_level, [0u8; 0x7f]);

    let stop2 = unlink(
        &mut elements,
        &mut counter,
        &mut head,
        0,
        0,
        &mut quantity,
        None,
        4,
        3,
    );
    assert_eq!(stop2, UnlinkStop::EventFull);
    assert_eq!(quantity, 20);
}
