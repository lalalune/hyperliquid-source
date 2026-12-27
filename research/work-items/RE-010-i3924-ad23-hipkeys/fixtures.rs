// MIT. Only the independent Rust probe is linked to this synthetic environment.
use std::cell::{Cell, RefCell};

#[derive(Default, Clone, Copy)]
struct Case {
    tag: u8,
    length: usize,
    failure: usize,
    value: usize,
    present: bool,
    flag: bool,
    count: usize,
}

thread_local! {
    static CASE: Cell<Case> = Cell::default();
    static CALLS: RefCell<Vec<String>> = RefCell::default();
}

fn record(call: &str) {
    CALLS.with_borrow_mut(|calls| calls.push(call.to_owned()))
}

fn boundary() -> Result<Case, Error> {
    let c = CASE.get();
    match c.failure {
        0 => Ok(c),
        1 => Err(Error::Unknown),
        2 => Err(Error::Other(payload())),
        _ => panic!("fixture failure code"),
    }
}

fn payload() -> [u128; 6] {
    std::array::from_fn(|i| u128::from_le_bytes(std::array::from_fn(|j| (16 * i + j + 1) as u8)))
}

fn lookup<'a>(rows: &'a Vec<Dex>, name: &str) -> Result<&'a Dex, Error> {
    record("name");
    assert_eq!(name.len(), CASE.get().length);
    boundary()?;
    Ok(&rows[0])
}

// The shared helper at 0x434fae0 is outside the measured bodies.
// Its success key uses the same row predicate as the selector.
fn resolve(name: &String, rows: &Vec<Dex>) -> Result<Key, Error> {
    if name.len() > 100 {
        return Err(Error::TooLong(name));
    }
    let i = lookup(rows, name)?.index;
    let row = rows.get(i).ok_or(RowError::Unknown).unwrap();
    Ok(Key::Explicit(row.flag()))
}

fn parse(_s: &State, _name: &String) -> Result<usize, Error> {
    record("coin");
    Ok(boundary()?.value)
}

fn mapped<'a>(s: &'a State, _m: &'a Map, kind: u8) -> Mapped<'a> {
    record(&format!("map{kind}"));
    let c = boundary()?;
    static EMPTY: String = String::new();
    Ok((vec![&EMPTY; c.count], &s.rows[c.value], !c.flag))
}

fn setup(c: Case) -> (Action, State) {
    let name = "x".repeat(c.length);
    let register = |name| Register {
        option: if c.present { 0 } else { i64::MIN },
        fields: [0; 0x3d - 16],
        flag: c.flag,
        other: [0; 0x78 - 0x3e],
        name,
    };
    let map = Map([0; 4]);
    let a = match c.tag {
        0 => Action::RegisterA(register(name)),
        1 => Action::RegisterB(register(name)),
        2 => Action::Name2([0; 8], name),
        3 => Action::Coin3(name),
        4 => Action::Name4(name),
        5 => Action::Name5([0; 2], name),
        6 => Action::Map6(map),
        7 => Action::Map7(map),
        8 => Action::Map8(map),
        9 => Action::Map9(map),
        10 => Action::Map10(map),
        11 => Action::Name11(name),
        12 => Action::Map12(map),
        13 => Action::Map13(map),
        14 => Action::Name14(name),
        15 => Action::Coin15([0; 3], name),
        16 => Action::Pair(Pair {
            name,
            fields: [0; 0x6d - 32],
            flag: c.flag,
        }),
        17 => Action::Name17([0; 14], name),
        _ => panic!("fixture tag"),
    };
    let rows = (0..3)
        .map(|i| Dex {
            a: [0; 0x50],
            index: if i == 0 { c.value } else { i },
            b: [0; 0x378 - 0x58],
            tag: if i == 0 { i64::MIN } else { 0 },
            c: [0; 0x408 - 0x380],
            class: if i == 2 { i64::MIN + 1 } else { 0 },
            d: [0; 0x510 - 0x410],
        })
        .collect();
    let s = State {
        #[cfg(recording)]
        head: [0; 0x1330],
        #[cfg(not(recording))]
        head: [0; 0x7c0],
        rows,
    };
    (a, s)
}

fn main() {
    use std::mem::{align_of, offset_of, size_of};
    assert_eq!(size_of::<Dex>(), 0x510);
    assert_eq!(offset_of!(Dex, tag), 0x378);
    assert_eq!(offset_of!(Dex, class), 0x408);
    assert_eq!(
        offset_of!(State, rows),
        if cfg!(recording) { 0x1330 } else { 0x7c0 }
    );
    assert_eq!(size_of::<Key>(), 16);
    assert_eq!(size_of::<Error>(), 112);
    assert_eq!(align_of::<Error>(), 16);
    assert_eq!(size_of::<Result<BTreeSet<Key>, Error>>(), 112);
    assert_eq!(size_of::<Mapped<'static>>(), 112);
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::io::stdin().lines() {
        let values: Vec<usize> = line
            .unwrap()
            .split_whitespace()
            .map(|w| w.parse().unwrap())
            .collect();
        let [tag, length, failure, value, present, flag, count] = values[..] else {
            panic!("fixture fields")
        };
        let c = Case {
            tag: tag.try_into().unwrap(),
            length,
            failure,
            value,
            present: present != 0,
            flag: flag != 0,
            count,
        };
        CASE.set(c);
        CALLS.with_borrow_mut(|calls| calls.clear());
        let (a, s) = setup(c);
        let reply = match std::panic::catch_unwind(|| select(&a, &s)) {
            Ok(Ok(keys)) => keys
                .iter()
                .map(|k| match k {
                    Key::Explicit(false) => '0',
                    Key::Explicit(true) => '1',
                    _ => panic!("unexpected key"),
                })
                .collect::<String>(),
            Ok(Err(Error::Unknown)) => "err156".into(),
            Ok(Err(Error::TooLong(text))) => {
                let offset = text as usize - std::ptr::addr_of!(a) as usize;
                format!("err158+{offset}")
            }
            Ok(Err(Error::Other(p))) => {
                assert_eq!(payload(), p);
                "payload".into()
            }
            Ok(Err(_)) => panic!("unexpected error"),
            Err(panic) => {
                let msg = panic
                    .downcast_ref::<String>()
                    .expect("expected unwrap panic");
                assert!(msg.contains("Invalid perp DEX"));
                "panic".into()
            }
        };
        println!("{}|{reply}", CALLS.with_borrow(|calls| calls.join(",")));
    }
}
