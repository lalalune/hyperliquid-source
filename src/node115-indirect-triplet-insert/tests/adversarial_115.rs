#![forbid(unsafe_code)]

use node115_indirect_triplet_insert::{insert, Guard, Record};

#[test]
fn guard_rejects_k_zero_and_k_greater_than_len() {
    let keys = [[0u32, 0, 0]];
    let mut empty: [Record; 0] = [];
    assert_eq!(insert(&mut empty, &keys, 0), Err(Guard));
    assert_eq!(insert(&mut empty, &keys, 1), Err(Guard));

    let mut one = [Record { payload: 1, key: 0 }];
    assert_eq!(insert(&mut one, &keys, 0), Err(Guard));
    assert_eq!(insert(&mut one, &keys, 2), Err(Guard));
    assert_eq!(insert(&mut one, &keys, u64::MAX), Err(Guard));
    assert_eq!(insert(&mut one, &keys, 1), Ok(()));
}

#[test]
fn first_word_is_signed_i32_while_second_and_third_are_unsigned_u32() {
    // 0x8000_0000 as i32 == i32::MIN < 0 < 0x7fff_ffff as i32
    let keys = [
        [0x0000_0000, 0, 0],        // 0: (0, 0, 0)
        [0x8000_0000, u32::MAX, 0], // 1: (i32::MIN, u32::MAX, 0)
        [0x0000_0000, 0x8000_0000, 0], // 2: (0, 2^31, 0) -- unsigned > 0!
        [0x0000_0000, 0x8000_0000, 0x8000_0000], // 3: (0, 2^31, 2^31)
    ];
    let mut recs = [
        Record { payload: 10, key: 0 },
        Record { payload: 30, key: 3 },
        Record { payload: 20, key: 2 },
        Record { payload: 1, key: 1 },
    ];
    assert_eq!(insert(&mut recs, &keys, 2), Ok(()));
    let payloads: Vec<u64> = recs.iter().map(|r| r.payload).collect();
    assert_eq!(payloads, vec![1, 10, 20, 30]);
}

#[test]
fn equal_keys_preserve_stability_and_unsorted_prefix_stays_untouched_when_suffix_larger() {
    let keys = [[5, 0, 0], [1, 0, 0], [5, 0, 0], [10, 0, 0]];
    let mut recs = [
        Record { payload: 100, key: 0 }, // unsorted prefix: 5, 1
        Record { payload: 200, key: 1 },
        Record { payload: 300, key: 2 }, // suffix starts at k=2: key=5, key=10
        Record { payload: 400, key: 3 },
    ];
    assert_eq!(insert(&mut recs, &keys, 2), Ok(()));
    // k=2 (key 5) does not cross key 1 (< 5), so stays after payload 200; stability kept.
    let payloads: Vec<u64> = recs.iter().map(|r| r.payload).collect();
    assert_eq!(payloads, vec![100, 200, 300, 400]);

    // Insert equal key before a strictly larger element without crossing earlier equal key
    let mut eq = [
        Record { payload: 1, key: 1 },
        Record { payload: 2, key: 0 },
        Record { payload: 3, key: 2 },
    ];
    assert_eq!(insert(&mut eq, &keys, 2), Ok(()));
    assert_eq!(eq.iter().map(|r| r.payload).collect::<Vec<_>>(), vec![1, 2, 3]);
}

#[test]
#[should_panic(expected = "qualified key coordinates")]
fn out_of_bounds_key_index_panics_when_k_less_than_len() {
    let keys = [[1, 2, 3]];
    let mut recs = [
        Record { payload: 1, key: 0 },
        Record { payload: 2, key: 1 },
    ];
    let _ = insert(&mut recs, &keys, 1);
}
