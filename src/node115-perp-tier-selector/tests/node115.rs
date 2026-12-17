use node115_perp_tier_selector::{select, Frontier::*, Inputs, RingRow, RowOrigin, Storage};
// RE-001-perp-tier-selector-115, caller 0x3c43150 and search 0x4556c50.
#[test]
fn global_precedes_ring_and_wrap_selects_physical_row() {
    let rows = [
        RingRow {
            key: 55,
            fields: [3, 4, 5],
        },
        RingRow {
            key: 50,
            fields: [6, 7, 8],
        },
    ];
    let run = |key, head| {
        select(Inputs {
            key,
            guard: 1,
            retained: 99,
            storage: Storage::Ring {
                head,
                count: 2,
                rows: &rows,
            },
        })
    };
    assert_eq!(
        run(49, 1),
        Some(BeforeInitialize {
            key: 49,
            retained: 99
        })
    );
    assert_eq!(run(54, 1), Some(BeforeDiagnostic));
    for (key, physical, words) in [(50, 1, [6, 7, 8]), (55, 0, [3, 4, 5])] {
        assert_eq!(
            run(key, 1),
            Some(Returned {
                words,
                origin: RowOrigin::Ring {
                    physical,
                    byte_offset: 32
                }
            })
        );
    }
    assert_eq!(run(50, 0), None); // unsorted logical rows violate the adapter domain
}
