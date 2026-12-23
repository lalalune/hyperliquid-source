// Included in the offline reader test build by RE-007 part-risk-51.
use super::*;

#[test]
fn split_position_rows() {
    let mut ring = VecDeque::with_capacity(8);
    for key in 0..8 {
        ring.push_back((key, Position([key as u64; 8])));
    }
    ring.drain(..6);
    for key in [10, 12, 14] {
        ring.push_back((key, Position([key as u64; 8])));
    }
    assert_eq!(ring.as_slices().0.len(), 2);
    assert_eq!(ring.as_slices().1.len(), 3);
    for (asset, expected) in [
        (5, Err(0)),
        (6, Ok(0)),
        (7, Ok(1)),
        (9, Err(2)),
        (10, Ok(2)),
        (11, Err(3)),
        (14, Ok(4)),
        (usize::MAX, Err(5)),
    ] {
        assert_eq!(position_ring_search(&ring, &asset), expected);
    }
    let state = UserState {
        positions: SmallMap::Small(ring),
        rest: [0; 11],
    };
    assert_eq!(position_of(&state, 10).unwrap().0, [10; 8]);
    // A miss returns before indexing even an empty oracle vector.
    assert_eq!(
        user_state_net_ntl(&state, Some(9), 0, 0, &vec![], &Owner(0)),
        0
    );
}
