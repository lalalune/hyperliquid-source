// SPDX-License-Identifier: MIT
//! Only synthetic, deterministic returns at unclaimed boundaries.
use super::*;

fn addr(n: u8) -> Address {
    Address::from([n; 20])
}

pub(super) unsafe fn key_hash(_: u64, _: u64, _: &Address) -> u64 {
    0
}
pub(super) unsafe fn index_search(index: &AliasIndex, _: u64, user: &Address) -> Option<usize> {
    index.rows.iter().position(|r| r.key == *user)
}
pub(super) unsafe fn alias(map: &Aliases, user: Address) -> Option<Address> {
    map.index
        .rows
        .iter()
        .find(|r| r.key == user)
        .map(|r| r.value)
}
pub(super) unsafe fn delay(config: [u64; 8], p: u32, _: Iter<'_, Row>) -> Result<(), Error> {
    if p as u64 > config[0] {
        Err(Error::E90)
    } else {
        Ok(())
    }
}
pub(super) unsafe fn convert(
    row: Row,
    _: Address,
    _: *const u8,
    _: bool,
    _: usize,
) -> Result<Prepared, Error> {
    if row.fields[0] == 1 {
        return Err(Error::E91);
    }
    let asset = u32::from_le_bytes(row.fields[32..36].try_into().unwrap()) as usize;
    Ok(Prepared {
        fields: [0; 25],
        trigger: match row.fields[9] {
            2 => None,
            0 => Some(false),
            _ => Some(true),
        },
        pad: [0; 14],
        asset,
        side: row.side,
        reduce: row.reduce,
        tail: [0; 22],
    })
}
pub(super) unsafe fn cost(
    r: &Prepared,
    _: *const u8,
    _: bool,
    _: usize,
) -> Result<(usize, u64), Error> {
    if r.asset == 20 {
        Err(Error::E92)
    } else {
        Ok((r.asset, 1))
    }
}
pub(super) unsafe fn required(
    _: *const u8,
    costs: &[(usize, u64)],
    p: u32,
    _: bool,
    _: usize,
) -> Result<u64, Error> {
    if costs.iter().any(|x| x.0 == 21) {
        Err(Error::E93)
    } else {
        Ok(u64::from(p))
    }
}
pub(super) unsafe fn staking(s: &[u8; 8], user: &Address) -> u64 {
    if *user == addr(2) {
        u64::from_le_bytes(*s)
    } else {
        0
    }
}

fn state<A>(aux: A) -> State<A> {
    let mut approved = l1_map::L1Map::new();
    approved.insert(addr(3), 1000);
    let perms = Permissions {
        head: [0; 0x80],
        approved,
        tail: [0; 0x40],
    };
    State {
        ex: Exchange {
            head: [0; 0x3f0],
            spot_users: [(addr(4), types::SpotUser([0; 10]))].into_iter().collect(),
            mid: [0; 0x7c0 - 0x438],
            aux,
            clearinghouses: vec![],
        },
        before_approvals: [0; 0x888 - 0x7d8],
        accounts: [(addr(2), perms)].into_iter().collect(),
        before_stake: [0; 0xd88 - 0x8d0],
        staking: 100_000_000u64.to_le_bytes(),
        before_config: [0; 0x3858 - 0xd90],
        delay: [u64::MAX; 8],
        before_alias: [0; 0x3c58 - 0x3898],
        aliases: Aliases {
            pad: [0; 0x48],
            index: AliasIndex {
                rows: vec![AliasRow {
                    hash: 0,
                    key: addr(1),
                    value: addr(2),
                }],
                table: [0; 32],
                state: [0; 2],
            },
        },
    }
}
fn row(asset: u32, trigger: u8, side: bool, reduce: bool) -> Row {
    let mut fields = [0; 53];
    fields[9] = trigger;
    fields[32..36].copy_from_slice(&asset.to_le_bytes());
    Row {
        fields,
        side,
        reduce,
    }
}
fn limit() -> Row {
    row(8, 2, false, false)
}
fn child() -> Row {
    row(8, 1, true, true)
}
fn batch(orders: Vec<Row>, group: Group, fee: Option<u64>) -> Batch<Row> {
    Batch {
        orders,
        group,
        builder: fee.map(|f| Builder {
            rows: vec![Share {
                recipient: addr(4),
                amount: 100_000,
            }],
            fee: f,
            primary: addr(3),
        }),
    }
}
fn run<A, const SPOT: bool>(state: &State<A>, b: Batch<Row>) -> Result<Batch<Prepared>, Error> {
    prepare::<A, SPOT>(b, addr(1), state)
}
#[test]
fn delay_then_first_row_then_bid_then_empty() {
    let mut s = state(());
    s.delay[0] = 0;
    let bad = || {
        let mut r = limit();
        r.fields[0] = 1;
        r
    };
    assert!(matches!(
        run::<_, false>(&s, batch(vec![bad()], Group::P(1), None)),
        Err(Error::E90)
    ));
    s.delay[0] = u64::MAX;
    assert!(matches!(
        run::<_, true>(&s, batch(vec![child(), bad()], Group::P(u32::MAX), None)),
        Err(Error::E91)
    ));
    assert!(matches!(
        run::<_, false>(&s, batch(vec![], Group::P(100_000_001), None)),
        Err(Error::E182)
    ));
    assert!(matches!(
        run::<_, true>(&s, batch(vec![], Group::P(100_000_000), None)),
        Err(Error::E110)
    ));
    assert!(
        matches!(run::<_,false>(&s,batch(vec![limit()],Group::P(100_000_000),None)),Ok(b)
        if b.orders.len()==1 && b.orders[0].asset==8 && b.group.priority()==100_000_000)
    );
}
fn builders<A, const SPOT: bool>(s: &mut State<A>, cap: u64) {
    let with = |fee| batch(vec![limit()], Group::P(1), Some(fee));
    assert!(matches!(run::<_,SPOT>(s,with(cap)),Ok(b) if b.builder.as_ref().unwrap().fee==cap));
    let duplicate = |fee| {
        let mut b = with(fee);
        b.builder.as_mut().unwrap().rows[0].recipient = addr(3);
        b
    };
    assert!(matches!(
        run::<_, SPOT>(s, duplicate(cap + 1)),
        Err(Error::E314)
    ));
    assert!(matches!(
        run::<_, SPOT>(s, duplicate(cap)),
        Err(Error::E319)
    ));
    s.aliases.index.rows.push(AliasRow {
        hash: 0,
        key: addr(2),
        value: addr(5),
    });
    assert!(run::<_, SPOT>(s, with(cap)).is_ok());
    s.accounts.get_mut(&addr(2)).unwrap().approved.clear();
    assert!(matches!(run::<_, SPOT>(s, with(1)), Err(Error::E313)));
    assert!(run::<_, SPOT>(s, with(0)).is_ok());
    s.aliases.index.rows.clear();
    assert!(matches!(run::<_, SPOT>(s, with(0)), Err(Error::E313)));
    assert!(matches!(run::<_, SPOT>(s, duplicate(0)), Err(Error::E319)));
}
#[test]
fn both_layouts_and_caps() {
    builders::<_, true>(&mut state(()), 1000);
    builders::<_, true>(&mut state([0u8; 0xb70]), 1000);
    builders::<_, false>(&mut state(()), 100);
    builders::<_, false>(&mut state([0u8; 0xb70]), 100);
}
#[test]
fn unsupported_spot_precedes_builder_and_trigger_precedes_group() {
    let s = state([0u8; 0xb70]);
    for g in [Group::Normal, Group::Position] {
        assert!(matches!(
            run::<_, true>(&s, batch(vec![limit(), child()], g, Some(1001))),
            Err(Error::E260("Placing trigger orders"))
        ));
        assert!(matches!(
            run::<_, true>(&s, batch(vec![limit()], g, Some(1001))),
            Err(Error::E260("TP/SL"))
        ));
        assert!(matches!(
            run::<_, false>(&s, batch(vec![limit()], g, Some(101))),
            Err(Error::E314)
        ));
    }
}
#[test]
fn priority_requires_the_resolved_owner_and_skips_zero() {
    let mut s = state(());
    s.staking = 1u64.to_le_bytes();
    let with = |asset, p| batch(vec![row(asset, 2, false, false)], Group::P(p), None);
    assert!(run::<_, true>(&s, with(20, 0)).is_ok());
    assert!(matches!(run::<_, true>(&s, with(20, 2)), Err(Error::E92)));
    assert!(matches!(run::<_, false>(&s, with(21, 2)), Err(Error::E93)));
    assert!(matches!(run::<_, false>(&s, with(1, 2)), Err(Error::E184)));
    assert!(run::<_, true>(&s, with(1, 1)).is_ok());
    s.aliases.index.rows.clear();
    assert!(matches!(run::<_, true>(&s, with(1, 1)), Err(Error::E184)));
    assert!(run::<_, false>(&s, batch(vec![limit()], Group::Na, None)).is_ok());
}
#[test]
fn grouped_perpetual_orders_check_rows_before_count() {
    let s = state([0u8; 0xb70]);
    let normal = |rows| run::<_, false>(&s, batch(rows, Group::Normal, None));
    assert!(matches!(normal(vec![child()]), Err(Error::E114)));
    assert!(matches!(normal(vec![limit()]), Err(Error::E113)));
    assert!(matches!(normal(vec![limit(), limit()]), Err(Error::E115)));
    assert!(matches!(
        normal(vec![limit(), row(8, 1, false, false)]),
        Err(Error::E111)
    ));
    assert!(matches!(
        normal(vec![limit(), row(9, 1, true, false)]),
        Err(Error::E112)
    ));
    assert!(matches!(
        normal(vec![limit(), child(), child(), row(9, 1, true, true)]),
        Err(Error::E116)
    ));
    assert!(matches!(
        normal(vec![limit(), child(), child(), child()]),
        Err(Error::E113)
    ));
    assert!(normal(vec![limit(), child()]).is_ok());
    assert!(normal(vec![limit(), child(), child()]).is_ok());
    assert!(run::<_, false>(&s, batch(vec![child(), child()], Group::Position, None)).is_ok());
    assert!(matches!(
        run::<_, false>(&s, batch(vec![limit()], Group::Position, None)),
        Err(Error::E115)
    ));
}
