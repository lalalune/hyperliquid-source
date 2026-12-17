//! Node #115, RE-010. The builder fee is independent of each recipient share.
use exchange::{
    action_dispatch::{
        aliases::{AliasRow, AliasTable},
        builder_approval::{approve, Status},
    },
    action_wire::user::orders::{Builder, BuilderShare},
    builder_fees::OrderAccounts,
    orchestrator::Exchange,
    trading::OrderError,
    Address,
};
use std::collections::BTreeSet;

const USER: Address = [1; 20];
const OWNER: Address = [2; 20];
const PRIMARY: Address = [3; 20];

fn builder(fee: u64, shares: &[(u8, u64)]) -> Builder {
    Builder {
        builder: PRIMARY,
        fee,
        shares: shares
            .iter()
            .map(|&(id, share)| BuilderShare {
                builder: [id; 20],
                share,
            })
            .collect(),
    }
}

fn check(ex: &Exchange, input: Builder) -> Result<Address, OrderError> {
    let aliases = AliasTable {
        rows: &[AliasRow {
            hash: 0,
            key: USER,
            target: OWNER,
        }],
        controls: &[],
        buckets: &[],
        seeds: [0; 2],
    };
    let accounts = OrderAccounts {
        aliases: &aliases,
        perp_users: &[
            BTreeSet::from([[4; 20], [5; 20]]),
            BTreeSet::from([[6; 20]]),
        ],
        spot_users: &BTreeSet::from([[7; 20], [8; 20]]),
    };
    ex.authorize_order_builder(USER, &input, &accounts)
}

#[test]
fn approval_writer_and_owner_resolution() {
    let mut ex = Exchange::new();
    assert_eq!(
        approve(&mut ex.builder_approvals, USER, PRIMARY, 100),
        Status::Accepted
    );
    // Even fee zero requires the owner's row. The child approval is unrelated.
    assert_eq!(check(&ex, builder(0, &[])), Err(OrderError::Status(0x139)));
    assert_eq!(
        approve(&mut ex.builder_approvals, OWNER, PRIMARY, 0),
        Status::Accepted
    );
    assert_eq!(check(&ex, builder(0, &[])), Ok(OWNER));
    assert_eq!(check(&ex, builder(1, &[])), Err(OrderError::Status(0x139)));
    assert_eq!(
        approve(&mut ex.builder_approvals, OWNER, PRIMARY, 99),
        Status::Accepted
    );
    assert_eq!(check(&ex, builder(99, &[])), Ok(OWNER));
    assert_eq!(
        check(&ex, builder(100, &[])),
        Err(OrderError::Status(0x139))
    );
    let mut changed = builder(99, &[]);
    changed.builder[19] ^= 1;
    assert_eq!(check(&ex, changed), Err(OrderError::Status(0x139)));
}

#[test]
fn share_count_sum_and_recipient_precedence() {
    let mut ex = Exchange::new();
    type Case = (u64, &'static [(u8, u64)], u16);
    let cases: &[Case] = &[
        (101, &[(3, 0); 6], 0x13a),
        (100, &[(3, 0); 6], 0x13d),
        (100, &[(3, 0)], 0x13e),
        (100, &[(3, 1)], 0x13f),
        (100, &[(5, 1), (5, u64::MAX)], 0x13e),
        (100, &[(5, 100_000), (5, 1)], 0x13e),
        (100, &[(5, 99_999), (5, 1)], 0x13f),
        (100, &[(9, 1), (4, 0)], 0x140),
        (100, &[(4, 1), (9, 0)], 0x13e),
        (100, &[(4, 1), (6, 1), (7, 1)], 0x139),
    ];
    for &(fee, shares, tag) in cases {
        assert_eq!(
            check(&ex, builder(fee, shares)),
            Err(OrderError::Status(tag))
        );
    }
    assert_eq!(
        approve(&mut ex.builder_approvals, OWNER, PRIMARY, 100),
        Status::Accepted
    );
    for share in [1, 20_000] {
        let rows = [(4, share), (5, share), (6, share), (7, share), (8, share)];
        assert_eq!(check(&ex, builder(100, &rows)), Ok(OWNER));
    }
    assert_eq!(
        check(&ex, builder(100, &[(4, 100_001)])),
        Err(OrderError::Status(0x13e))
    );
}
