#![forbid(unsafe_code)]

use exchange::{clock::ExchangeTime, stake_requirement::StakeClock, Address};

#[repr(C)]
pub struct Context {
    prefix: [u8; 0x60],
    now: [u32; 3],
}

#[repr(C)]
pub struct Schema {
    prefix: [u8; 0x70],
    user: Address,
}

#[repr(C)]
pub struct Row<'a> {
    prefix: [u8; 0x378],
    marker: u64,
    other: [u8; 0xdc],
    deployment: [u32; 3],
    tag: u8,
    pad: [u8; 0x37],
    schema: &'a Schema,
    tail: [u8; 0x68],
}

#[repr(C)]
pub struct State<'a> {
    pub rows: std::slice::Iter<'a, Row<'a>>,
    pub user: &'a Address,
    pub flag: &'a bool,
    pub owner: &'a Context,
}

const _: () = {
    assert!(std::mem::size_of::<Row>() == 0x510);
    assert!(std::mem::offset_of!(Row, deployment) == 0x45c);
    assert!(std::mem::offset_of!(Row, tag) == 0x468);
    assert!(std::mem::offset_of!(Row, schema) == 0x4a0);
    assert!(std::mem::offset_of!(Schema, user) == 0x70);
    assert!(std::mem::size_of::<State>() == 40);
};

#[inline(never)]
fn past(owner: &Context, at: &[u32; 3]) -> bool {
    let at = std::hint::black_box(at);
    ExchangeTime::from_words(owner.now)
        .unwrap()
        .past_cooldown(ExchangeTime::from_words(*at).unwrap())
}

pub fn count(state: State) -> u64 {
    let State {
        rows,
        user,
        flag,
        owner,
    } = state;
    let units = |row: &Row| {
        let deployer = (row.marker != 1 << 63).then(|| row.schema.user);
        if deployer != Some(*user) {
            return 0;
        }
        if row.tag == 3 {
            return 0;
        }
        if row.tag != 1 {
            return 1;
        }
        if *flag {
            return 0;
        }
        let at = row.deployment;
        u64::from(!past(owner, &at))
    };
    let mut total = 0u64;
    for row in rows {
        let add = units(row);
        #[cfg(simple)]
        {
            total = total.saturating_add(add);
        }
        #[cfg(not(simple))]
        {
            let (value, overflow) = total.overflowing_add(add);
            total = if overflow {
                total.saturating_add(add)
            } else {
                value
            };
        }
    }
    total
}

pub fn evaluate(
    now: [u32; 3],
    user: Address,
    flag: bool,
    records: &[(u64, Address, u8, [u32; 3])],
) -> u64 {
    let owner = Context {
        prefix: [0; 0x60],
        now,
    };
    let schemas: Vec<_> = records
        .iter()
        .map(|&(_, user, _, _)| Schema {
            prefix: [0; 0x70],
            user,
        })
        .collect();
    let rows: Vec<_> = records
        .iter()
        .zip(&schemas)
        .map(|(&(marker, _, tag, deployment), schema)| Row {
            prefix: [0; 0x378],
            marker,
            other: [0; 0xdc],
            deployment,
            tag,
            pad: [0; 0x37],
            schema,
            tail: [0; 0x68],
        })
        .collect();
    count(State {
        rows: rows.iter(),
        user: &user,
        flag: &flag,
        owner: &owner,
    })
}
