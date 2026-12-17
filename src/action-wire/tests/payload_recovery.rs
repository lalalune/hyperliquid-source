use action_wire::payload_recovery::{has_typed_payload_check, payload_signer};

#[test]
fn payload_routes_follow_the_multisig_column() {
    let routes =
        include_str!("../../../research/work-items/RE-005-node115-action-signing/routes.tsv");
    let mut total = 0;
    for (index, row) in routes.lines().skip(1).enumerate() {
        let cols = row.split('\t').collect::<Vec<_>>();
        assert_eq!(index, cols[0].parse().unwrap());
        assert_eq!(has_typed_payload_check(index), cols[4] == "User");
        total += 1;
    }
    assert_eq!(total, 92);
    assert!(!has_typed_payload_check(92));
    assert!(!has_typed_payload_check(usize::MAX));
}

#[test]
fn present_even_if_zero() {
    for address in [[0; 20], [255; 20]] {
        assert_eq!(
            payload_signer(Some(address), (), |_| panic!("unexpected L1 fallback")),
            Ok::<_, u16>(address)
        );
    }
}

#[test]
fn absent_forwards_context_and_result() {
    for reply in [Err(0), Err(417), Ok([123; 20])] {
        let context = ([1; 20], [2; 20], 3);
        assert_eq!(
            payload_signer(None, context, |received| {
                assert_eq!(received, context);
                reply
            }),
            reply
        );
    }
}
