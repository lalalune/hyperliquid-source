//! Node #115 iterator ABI experiment. See README for the two owner layouts.
#![forbid(unsafe_code)]
use exchange::stake_requirement::{StakeRequirement as Kind, STAKE_REQUIREMENT_TABLE as TABLE};
use std::io::{self, BufRead};
use std::ops::ControlFlow::{self, Break, Continue};

type Address = [u8; 20];

#[derive(Clone, Copy)]
#[repr(u8)]
enum Column {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

#[repr(C)]
struct Owner<const N: usize> {
    prefix: [u8; N],
    chain: Column,
    // Probe-only count provider. No claim about owner data after the chain byte.
    query: fn(Kind, &Owner<N>, Address, bool) -> u64,
    input: u64,
    expected: (usize, Address, bool),
}

#[repr(C)]
struct Cursor<'a, const N: usize> {
    extra: &'a Option<Kind>,
    owner: &'a Owner<N>,
    user: &'a Address,
    flag: &'a bool,
    front: usize,
    back: usize,
}

// These two other discriminants constrain the size, cleanup and None niche.
// The comparison only supplies None or the observed multiplication error.
#[allow(dead_code)]
#[repr(u16)]
enum Failure {
    Opaque([u64; 12], fn(&mut [u64; 12])) = 0,
    Multiply = 0xc5,
    Last = 0x1a1,
}

impl Drop for Failure {
    #[inline(never)]
    fn drop(&mut self) {
        if let Failure::Opaque(data, release) = self {
            release(data);
        }
    }
}

#[inline(never)]
fn count<const N: usize>(kind: Kind, owner: &Owner<N>, user: Address, flag: bool) -> u64 {
    (owner.query)(kind, owner, user, flag)
}

fn row(k: Kind) -> &'static [u64; 4] {
    match k {
        Kind::Hip3PerpDex | Kind::OutcomeDeployer => &TABLE[0],
        Kind::SpotQuoteToken => &TABLE[1],
        Kind::UserSetMembership => &TABLE[2],
    }
}

impl<const N: usize> Cursor<'_, N> {
    #[inline(always)]
    #[track_caller]
    fn next(&mut self) -> Option<Kind> {
        let next = self.front + 1;
        let end = next + self.back > 4;
        self.front = if end { 4 } else { next };
        if end | (next - 1 >= 4) {
            return None;
        }
        match next - 1 {
            0 => Some(Kind::Hip3PerpDex),
            1 => Some(Kind::SpotQuoteToken),
            2 => Some(Kind::UserSetMembership),
            3 => Some(Kind::OutcomeDeployer),
            _ => None,
        }
    }

    #[inline(never)]
    fn step(&mut self, _state: &mut (), slot: &mut Option<Failure>) -> ControlFlow<Option<u64>> {
        let Some(kind) = self.next() else {
            return Continue(());
        };
        let bonus = u64::from(*self.extra == Some(kind));
        let base = count(kind, self.owner, *self.user, *self.flag);
        let (sum, carry) = base.overflowing_add(bonus);
        let units = if carry {
            base.saturating_add(bonus)
        } else {
            sum
        };
        let column = self.owner.chain as usize;
        let amount = units
            .checked_mul(row(kind)[column])
            .ok_or(Failure::Multiply);
        match amount {
            Ok(value) => Break(Some(value)),
            Err(error) => {
                *slot = Some(error);
                Break(None)
            }
        }
    }
}

fn invoke<'a, const N: usize>(
    cursor: &mut Cursor<'a, N>,
    slot: &mut Option<Failure>,
) -> ControlFlow<Option<u64>> {
    // Keep the callback ABI, including the unused second pointer.
    let step = std::hint::black_box(
        Cursor::step
            as fn(&mut Cursor<'a, N>, &mut (), &mut Option<Failure>) -> ControlFlow<Option<u64>>,
    );
    step(cursor, &mut (), slot)
}

fn run<const N: usize>([front, back, extra, column, seed, flag, input, old]: [u64; 8]) {
    let user = std::array::from_fn(|i| (seed as u8).wrapping_add(i as u8));
    let flag = flag != 0;
    let chain = [
        Column::Local,
        Column::Sandbox,
        Column::Testnet,
        Column::Mainnet,
    ][column as usize];
    let owner = Owner {
        prefix: [0; N],
        chain,
        input,
        expected: (front as usize, user, flag),
        query: |kind, ctx, user, flag| {
            assert_eq!(ctx.expected, (kind as usize, user, flag));
            ctx.input
        },
    };
    let extra = Kind::ALL.get(extra as usize).copied();
    let mut cursor = Cursor {
        owner: &owner,
        user: &user,
        flag: &flag,
        extra: &extra,
        front: front as usize,
        back: back as usize,
    };
    let mut slot = (old == 0xc5).then_some(Failure::Multiply);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        invoke(&mut cursor, &mut slot)
    }));
    let (tag, value) = match result {
        Ok(Break(None)) => (0, None),
        Ok(Break(Some(value))) => (1, Some(value)),
        Ok(Continue(())) => (2, None),
        Err(_) => (3, None),
    };
    let error = if slot.is_some() { 0xc5 } else { 0x1a2 };
    println!(
        "{} {tag} {error} {}",
        cursor.front,
        value.map_or("-".into(), |v| v.to_string())
    );
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let offset = fields.next().unwrap();
        let input = std::array::from_fn(|_| fields.next().unwrap());
        assert_eq!(fields.next(), None);
        match offset {
            0xb9a => run::<0xb9a>(input),
            #[cfg(paired)]
            0x170a => run::<0x170a>(input),
            _ => panic!("unknown owner"),
        }
    }
}
