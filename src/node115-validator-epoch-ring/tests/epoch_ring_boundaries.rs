use node115_validator_epoch_ring::{InvalidView, Search, search};

#[test]
fn wrapped_ring_found_missing_and_extremes() {
    // Physical: [30, 40, 10, 20], head=2, live=4 -> logical [10, 20, 30, 40]
    let ring = [30, 40, 10, 20];
    assert_eq!(search(&ring, 2, 4, 10), Ok(Search::Found { logical_index: 0 }));
    assert_eq!(search(&ring, 2, 4, 30), Ok(Search::Found { logical_index: 2 }));
    assert_eq!(search(&ring, 2, 4, 40), Ok(Search::Found { logical_index: 3 }));
    assert_eq!(search(&ring, 2, 4, 5), Ok(Search::Missing { insertion_index: 0 }));
    assert_eq!(search(&ring, 2, 4, 25), Ok(Search::Missing { insertion_index: 2 }));
    assert_eq!(search(&ring, 2, 4, u64::MAX), Ok(Search::Missing { insertion_index: 4 }));
}

#[test]
fn bounds_and_unsorted_order_rejected() {
    assert_eq!(search(&[], 1, 0, 0), Err(InvalidView::Bounds));
    assert_eq!(search(&[1, 2], 2, 1, 1), Err(InvalidView::Bounds));
    assert_eq!(search(&[1, 2], 0, 3, 1), Err(InvalidView::Bounds));
    assert_eq!(search(&[10, 5], 0, 2, 5), Err(InvalidView::Order));
    assert_eq!(search(&[5, 20, 10], 2, 3, 10), Err(InvalidView::Order));
}
