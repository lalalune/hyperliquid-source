use node115_bounded_offset::{select_row, RowSelection::*};

#[test]
fn alternate_precedes_empty() {
    let sentinel = 1 << 63;
    assert_eq!(select_row([sentinel, 0, 0, 0]), Alternate);
    for capacity in [sentinel - 1, sentinel + 1] {
        assert_eq!(select_row([capacity, 0, 0, 0]), Missing);
    }
}

#[test]
fn last_before_seam_and_first_after_wrap() {
    assert_eq!(
        select_row([8, 100, 5, 3]),
        Row {
            first: 548,
            second: 580
        }
    );
    assert_eq!(
        select_row([8, 100, 5, 4]),
        Row {
            first: 100,
            second: 132
        }
    );
}

#[test]
fn single_subtraction_and_address_wrap() {
    // Head plus offset reaches twice capacity. A modulo would give zero.
    assert_eq!(
        select_row([8, 0, 8, 9]),
        Row {
            first: 512,
            second: 544
        }
    );
    assert_eq!(
        select_row([8, u64::MAX - 15, 0, 1]),
        Row {
            first: u64::MAX - 15,
            second: 16
        }
    );
}
