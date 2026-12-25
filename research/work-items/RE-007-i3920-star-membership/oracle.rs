//! Synthetic boundary probes. This binary contains only independently compiled Rust and its dependencies.
#![forbid(unsafe_code)]
#[allow(dead_code)]
mod switch;
use std::collections::VecDeque;
use std::process::ExitCode;
use switch::{set_user, DexKind, ExchangeError as Error, PerpDex as Row};

type User = [u8; 20];
type Approvals = base::l1_map::L1Map<User, Option<(bool, bool)>>;

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Row>() == 0x510);
    assert!(offset_of!(Row, kind) == 0x378);
    assert!(offset_of!(Row, users) == 0x408);
    assert!(size_of::<(User, Option<(bool, bool)>)>() == 22);
    assert!(size_of::<Result<(), Error>>() == 0x70);
    assert!(align_of::<Result<(), Error>>() == 16);
};

fn key(i: u32) -> User {
    let mut u = [0u8; 20];
    u[16..].copy_from_slice(&i.to_be_bytes());
    u
}

fn status(result: Result<(), Error>) -> u16 {
    match result {
        Ok(()) => 0x1a2,
        Err(Error::NotHip3) => 0x19e,
        Err(Error::TooMany(s)) if s == "too many users" => 0xf0,
        _ => panic!("unexpected result"),
    }
}

fn map(n: u32, large: bool) -> Approvals {
    let rows = (0..n).map(|i| {
        let flags = (i % 5 != 0).then_some((i & 1 != 0, i & 2 != 0));
        (key(2 * i), flags)
    });
    if large {
        return Approvals::Large(rows.collect());
    }
    let mut ring = VecDeque::with_capacity(n as usize + 1);
    for _ in 0..n / 2 {
        ring.push_back((key(0), None));
        ring.pop_front();
    }
    ring.extend(rows);
    if n > 4 {
        assert!(!ring.as_slices().1.is_empty());
    }
    Approvals::Small(ring)
}

#[derive(Default)]
struct Counts {
    unavailable: usize,
    rejected: usize,
    ok: usize,
    bad: usize,
}

fn check(counts: &mut Counts, main: bool, users: Option<Approvals>, user: User, enable: bool) {
    // The specification tracks all keys, including those with no flags, in linear order.
    let mut expected = users
        .as_ref()
        .map(|map| map.iter().map(|(&k, &v)| (k, v)).collect::<Vec<_>>());
    let expected_status = match expected.as_mut() {
        Some(rows) if !main => {
            let idx = rows.iter().position(|(key, _)| *key == user);
            match (enable, idx) {
                (true, None) if rows.len() >= 10000 => 0xf0,
                _ => {
                    match (enable, idx) {
                        (true, None) => {
                            rows.push((user, Some((false, false))));
                            rows.sort_unstable_by_key(|&(k, _)| k);
                        }
                        (true, Some(i)) if rows[i].1.is_none() => rows[i].1 = Some((false, false)),
                        (false, Some(i)) => rows[i].1 = None,
                        _ => {}
                    }
                    0x1a2
                }
            }
        }
        _ => 0x19e,
    };
    let mut row = Row {
        head: [0; 111],
        pad390: [0; 15],
        users,
        tail: [0; 29],
        kind: if main {
            DexKind::Main
        } else {
            DexKind::Hip3(String::new())
        },
    };
    let out = status(set_user(&mut row, &user, enable));
    let actual = row
        .users
        .as_ref()
        .map(|map| map.iter().map(|(&k, &v)| (k, v)).collect::<Vec<_>>());
    match expected_status {
        0x19e => counts.unavailable += 1,
        0xf0 => counts.rejected += 1,
        _ => counts.ok += 1,
    }
    if out != expected_status || actual != expected {
        counts.bad += 1;
    }
}

fn main() -> ExitCode {
    std::hint::black_box(set_user as fn(&mut Row, &User, bool) -> Result<(), Error>);
    let mut counts = Counts::default();
    for enable in [false, true] {
        for main in [true, false] {
            check(&mut counts, main, None, key(0), enable);
            check(&mut counts, main, Some(map(12, false)), key(2), enable);
        }
        for large in [false, true] {
            for n in [0, 1, 6, 31, 32, 63, 64, 65, 9_999, 10_000, 10_001] {
                if !large && n > 64 {
                    continue;
                }
                for user in [
                    key(0),
                    key(1),
                    key(2),
                    key(4),
                    key(6),
                    key(8),
                    key(2 * n),
                    [0xff; 20],
                ] {
                    check(&mut counts, false, Some(map(n, large)), user, enable);
                }
            }
        }
    }
    // Repeated updates on the same entry at and below saturation.
    for (n, large) in [(12, false), (10_000, true)] {
        let mut row = Row {
            head: [0; 111],
            pad390: [0; 15],
            tail: [0; 29],
            kind: DexKind::Hip3(String::new()),
            users: Some(map(n, large)),
        };
        for enable in [false, false, true, true] {
            let code = status(set_user(&mut row, &key(6), enable));
            let table = row.users.as_ref().unwrap();
            counts.ok += 1;
            if code != 0x1a2
                || table.len() != n as usize
                || table.get(&key(6)) != Some(&enable.then_some((false, false)))
            {
                counts.bad += 1;
            }
        }
    }
    println!(
        "unavailable {} full {} success {} differences {}",
        counts.unavailable, counts.rejected, counts.ok, counts.bad
    );
    if counts.bad == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
