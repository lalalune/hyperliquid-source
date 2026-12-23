use node115_claim_rewards::{Fault, Metadata, Row, claim, credit_account};
use std::collections::BTreeMap;

const META: Metadata = Metadata {
    width: 0,
    decimals: 0,
};

#[test]
fn writer_pairs_credit_individually() {
    let user = [1; 20];
    let rows = [0, 1, 2].map(|key| Row {
        key,
        pending: if key == 2 { 99_999_999 } else { 100_999_999 },
        claimed: 0,
    });
    let mut users = BTreeMap::from([(user, rows.to_vec())]);
    let out = claim(&mut users, &user, &[META; 3]).unwrap();
    let mut account = -201;
    for pair in out.claims {
        credit_account(&mut account, pair, 1, b"", &[META; 3]).unwrap();
    }
    assert_eq!(account, -1);
    assert_eq!(users[&user][2].pending, 99_999_999);
    assert_eq!(claim(&mut users, &user, &[META; 3]).unwrap().status, 0xab);
}

#[test]
fn short_circuits_and_faults_preserve_word() {
    let mut word = 17;
    credit_account(&mut word, (0, 1_000_000), 0, b"", &[]).unwrap();
    credit_account(&mut word, (3, 1), 0, b"", &[]).unwrap();
    assert_eq!(
        credit_account(&mut word, (3, 1), 1, b"", &[]),
        Err(Fault::MissingMetadata)
    );
    for (width, decimals) in [(0, 1), (20, 0)] {
        assert_eq!(
            credit_account(
                &mut word,
                (1, 1),
                1,
                b"",
                &[META, Metadata { width, decimals }]
            ),
            Err(Fault::InvalidExponent)
        );
    }
    assert_eq!(word, 18);
}
