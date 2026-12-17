use node115_child_reserve_fold::{fold, CallResultWords, FrameWords, SpecialStatus54};

#[test]
fn status_54_returns_err_and_leaves_frame_untouched() {
    let original = FrameWords {
        word_190: 0xdead_beef_cafe_babe,
        word_198: -123_456,
    };
    let mut frame = original;
    let err = fold(
        &mut frame,
        CallResultWords {
            word_58: 42,
            word_60: 99,
            raw_status_70: 54,
        },
    );
    assert_eq!(err, Err(SpecialStatus54));
    assert_eq!(frame, original);
}

#[test]
fn statuses_1_through_4_update_both_words_with_saturating_i64_add() {
    for status in 1u8..=4 {
        let mut frame = FrameWords {
            word_190: 999,
            word_198: i64::MAX - 5,
        };
        fold(
            &mut frame,
            CallResultWords {
                word_58: 1234,
                word_60: 100,
                raw_status_70: status,
            },
        )
        .unwrap();
        assert_eq!(frame.word_190, 1234);
        assert_eq!(frame.word_198, i64::MAX);

        let mut neg_frame = FrameWords {
            word_190: 0,
            word_198: i64::MIN + 3,
        };
        fold(
            &mut neg_frame,
            CallResultWords {
                word_58: u64::MAX,
                word_60: -10,
                raw_status_70: status,
            },
        )
        .unwrap();
        assert_eq!(neg_frame.word_190, u64::MAX);
        assert_eq!(neg_frame.word_198, i64::MIN);
    }
}

#[test]
fn non_1_to_4_non_54_statuses_saturate_word_190_and_preserve_word_198() {
    for status in [0u8, 5, 53, 55, 127, 255] {
        // Underflow saturation to 0.
        let mut frame = FrameWords {
            word_190: 777,
            word_198: -42,
        };
        fold(
            &mut frame,
            CallResultWords {
                word_58: 10,
                word_60: i64::MIN,
                raw_status_70: status,
            },
        )
        .unwrap();
        assert_eq!(frame.word_190, 0);
        assert_eq!(frame.word_198, -42);

        // Overflow saturation to u64::MAX.
        let mut high = FrameWords {
            word_190: 0,
            word_198: 99,
        };
        fold(
            &mut high,
            CallResultWords {
                word_58: u64::MAX - 5,
                word_60: 20,
                raw_status_70: status,
            },
        )
        .unwrap();
        assert_eq!(high.word_190, u64::MAX);
        assert_eq!(high.word_198, 99);
    }
}

#[test]
fn exhaustive_u8_status_partition_matches_node115_branches() {
    for status in 0u8..=255 {
        let mut frame = FrameWords {
            word_190: 100,
            word_198: 50,
        };
        let res = fold(
            &mut frame,
            CallResultWords {
                word_58: 20,
                word_60: 7,
                raw_status_70: status,
            },
        );
        if status == 54 {
            assert_eq!(res, Err(SpecialStatus54));
            assert_eq!(frame, FrameWords { word_190: 100, word_198: 50 });
        } else if (1..=4).contains(&status) {
            assert_eq!(res, Ok(()));
            assert_eq!(frame, FrameWords { word_190: 20, word_198: 57 });
        } else {
            assert_eq!(res, Ok(()));
            assert_eq!(frame, FrameWords { word_190: 27, word_198: 50 });
        }
    }
}
