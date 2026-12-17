use node115_stake_cursor::{
    cursor_prefix, post_helper, CursorNext, CursorObservation, Index4, ItemNext, ItemObservation,
    ObservedColumn,
};

#[test]
fn index4_and_observed_column_bounds() {
    for raw in 0u8..4 {
        assert!(Index4::new(raw).is_some());
        assert!(ObservedColumn::new(raw).is_some());
    }
    for raw in 4u8..=u8::MAX {
        assert_eq!(Index4::new(raw), None);
        assert_eq!(ObservedColumn::new(raw), None);
    }
}

#[test]
fn cursor_prefix_checked_overflow_and_terminal_boundaries() {
    let payload = [0x77; 20];
    assert_eq!(
        cursor_prefix(u64::MAX, 0, 0, 1, payload),
        CursorObservation {
            cursor: u64::MAX,
            wrote_cursor: false,
            next: CursorNext::DiagnosticBoundary,
        }
    );
    assert_eq!(
        cursor_prefix(0, u64::MAX, 0, 1, payload),
        CursorObservation {
            cursor: 0,
            wrote_cursor: false,
            next: CursorNext::DiagnosticBoundary,
        }
    );
    // total = 2 + (2 + 1) = 5 -> cursor clamped to 4, Terminal
    assert_eq!(
        cursor_prefix(2, 2, 2, 9, payload),
        CursorObservation {
            cursor: 4,
            wrote_cursor: true,
            next: CursorNext::Terminal { index: 2 },
        }
    );
    // index = 4, offset = 0 -> total = 5 -> Terminal
    assert_eq!(
        cursor_prefix(4, 0, 4, 9, payload),
        CursorObservation {
            cursor: 4,
            wrote_cursor: true,
            next: CursorNext::Terminal { index: 4 },
        }
    );
}

#[test]
fn cursor_prefix_active_bonus_and_payload_forwarding() {
    let payload = core::array::from_fn(|i| i as u8);
    let hit = cursor_prefix(3, 0, 3, 0xaa, payload);
    assert_eq!(
        hit,
        CursorObservation {
            cursor: 4,
            wrote_cursor: true,
            next: CursorNext::NumericHelperBoundary {
                index: 3,
                bonus: true,
                selector: 0xaa,
                payload,
            },
        }
    );
    let miss = cursor_prefix(3, 0, 2, 0xbb, payload);
    assert_eq!(
        miss.next,
        CursorNext::NumericHelperBoundary {
            index: 3,
            bonus: false,
            selector: 0xbb,
            payload,
        }
    );
}

#[test]
fn post_helper_rows_saturation_and_overflow_tag_routing() {
    let col0 = ObservedColumn::new(0).unwrap();
    // Row 0 and Row 3 share table A (multiplier 100_000 for col 0)
    assert_eq!(
        post_helper(Index4::new(0).unwrap(), 10, true, col0, 0x1a2),
        ItemObservation {
            output_tag: 0x1a2,
            wrote_tag: false,
            next: ItemNext::Yield(1_100_000),
        }
    );
    assert_eq!(
        post_helper(Index4::new(3).unwrap(), 10, true, col0, 0x1a2),
        post_helper(Index4::new(0).unwrap(), 10, true, col0, 0x1a2)
    );
    // Overflow with old_tag 0x1a2 or 0xc5 writes 0xc5
    for old_tag in [0x1a2u16, 0xc5] {
        assert_eq!(
            post_helper(Index4::new(1).unwrap(), u64::MAX, true, col0, old_tag),
            ItemObservation {
                output_tag: 0xc5,
                wrote_tag: true,
                next: ItemNext::FailedRawC5,
            }
        );
    }
    // Overflow with any other old_tag stops at ExistingCleanupBoundary without writing tag
    assert_eq!(
        post_helper(Index4::new(2).unwrap(), u64::MAX, false, col0, 0x42),
        ItemObservation {
            output_tag: 0x42,
            wrote_tag: false,
            next: ItemNext::ExistingCleanupBoundary,
        }
    );
}
