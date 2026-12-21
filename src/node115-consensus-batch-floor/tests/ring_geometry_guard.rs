use node115_consensus_batch_floor::{Block, Known};

#[test]
fn ring_get_rejects_invalid_geometry_without_panicking() {
    let sample = Block {
        tag18_is_min_plus_one: true,
        taga8_is_min_plus_one: false,
        round50: 1,
        rounda0: 1,
        round48: 1,
        roundd8: 1,
    };

    // Empty backing with non-zero len panics with divide-by-zero (% rows.len()).
    let empty_with_len = Known::Ring {
        rows: Vec::new(),
        head: 0,
        len: 1,
    };
    assert_eq!(empty_with_len.get(&[0u8; 32]), None);

    // head == usize::MAX with len >= 2 panics with addition overflow (head + mid).
    let overflow_head = Known::Ring {
        rows: vec![([0u8; 32], sample.clone())],
        head: usize::MAX,
        len: 2,
    };
    assert_eq!(overflow_head.get(&[0u8; 32]), None);

    // len > rows.len() violates ring geometry checked by Known::ring.
    let overlong = Known::Ring {
        rows: vec![([0u8; 32], sample.clone())],
        head: 0,
        len: 2,
    };
    assert_eq!(overlong.get(&[0u8; 32]), None);

    // Valid wrapped ring still finds keys cleanly.
    let valid = Known::ring(
        vec![([2u8; 32], sample.clone()), ([1u8; 32], sample.clone())],
        1,
        2,
    )
    .unwrap();
    assert_eq!(valid.get(&[1u8; 32]), Some(&sample));
    assert_eq!(valid.get(&[2u8; 32]), Some(&sample));
    assert_eq!(valid.get(&[3u8; 32]), None);
}
