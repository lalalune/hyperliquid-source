// RE-010 #3920. Handler projection for selector zero and completed membership lookup.
#[allow(dead_code)]
#[path = "../src/main.rs"]
mod switch;

use base::l1_map::L1Map;
use switch::{set_user, DexKind, ExchangeError, PerpDex};

struct Row {
    // Separate from the kind field. The name is indirect through row + 0x4a0.
    name: &'static [u8],
    dex: PerpDex,
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Reply(u8, u16),
    MissingFirst,
    InvalidIndex,
}

use Outcome::*;

fn named_switch(
    state: u8,
    rows: &mut [Row],
    name: &[u8],
    user: &[u8; 20],
    enable: bool,
) -> Outcome {
    if state == 3 {
        return Reply(15, 0x91);
    }
    let source = if name.is_empty() {
        let Some(first) = rows.first() else {
            return MissingFirst;
        };
        first
    } else {
        let Some(found) = rows
            .iter()
            .find(|r| matches!(r.dex.kind, DexKind::Hip3(_)) && r.name == name)
        else {
            return Reply(15, 0x156);
        };
        found
    };
    if matches!(source.dex.kind, DexKind::Main) || source.dex.users.is_none() {
        return Reply(15, 0x19e);
    }
    let index = source.dex.head[0x50 / 8] as usize;
    let Some(target) = rows.get_mut(index) else {
        return InvalidIndex;
    };
    match set_user(&mut target.dex, user, enable) {
        Ok(()) => Reply(14, 0x1a2),
        Err(ExchangeError::NotHip3) => Reply(15, 0x19e),
        Err(ExchangeError::TooMany(_)) => Reply(15, 0xf0),
        Err(_) => unreachable!(),
    }
}

fn row(name: &'static [u8], index: u64) -> Row {
    let mut head = [0; 111];
    head[10] = index;
    Row {
        name,
        dex: PerpDex {
            head,
            kind: DexKind::Hip3("distinct".into()),
            pad390: [0; 15],
            users: Some(L1Map::new()),
        },
    }
}

#[test]
fn first_match_routes_by_stored_index() {
    let mut rows = [row(b"A", 0), row(b"A", 2), row(b"B", 2), row(b"A", 3)];
    rows[0].dex.kind = DexKind::Main;
    let user = &[9; 20];
    for (state, enable, expected) in [(2, true, Some((false, false))), (4, false, None)] {
        assert_eq!(
            named_switch(state, &mut rows, b"A", user, enable),
            Reply(14, 0x1a2)
        );
        for (i, r) in rows.iter().enumerate() {
            assert_eq!(
                r.dex.users.as_ref().unwrap().get(user),
                (i == 2).then_some(&expected)
            );
        }
    }
    rows[2].dex.kind = DexKind::Main;
    assert_eq!(
        named_switch(0, &mut rows, b"A", user, true),
        Reply(15, 0x19e)
    );
}

#[test]
fn precedence_and_boundaries() {
    let run =
        |state, rows: &mut [Row], name: &[u8]| named_switch(state, rows, name, &[0; 20], true);
    assert_eq!(run(3, &mut [], b""), Reply(15, 0x91));
    assert_eq!(run(0, &mut [], b""), MissingFirst);
    assert_eq!(run(0, &mut [], b"A"), Reply(15, 0x156));
    let mut rows = [row(b"A", 1)];
    for name in [b"a".as_slice(), b"A\0", b"AA"] {
        assert_eq!(run(0, &mut rows, name), Reply(15, 0x156));
    }
    assert_eq!(run(0, &mut rows, b"A"), InvalidIndex);
    rows[0].dex.head[10] = u64::MAX;
    assert_eq!(run(0, &mut rows, b""), InvalidIndex);
    rows[0].dex.users = None;
    assert_eq!(run(0, &mut rows, b"A"), Reply(15, 0x19e));
    rows[0].dex.kind = DexKind::Main;
    assert_eq!(run(0, &mut rows, b"A"), Reply(15, 0x156));
    assert_eq!(run(0, &mut rows, b""), Reply(15, 0x19e));
}
