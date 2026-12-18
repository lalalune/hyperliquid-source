// Synthetic boundary implementations only. The fixture records final delivery in p0.
unsafe fn lookup(meta: &[u8; 0x2aa - 0xd8], caller: &User, r: &Request) -> Result<User, Error> {
    assert_eq!(meta[2], 7);
    assert_eq!(caller, &[99; 20]);
    assert_eq!(r.name, "venue");
    if meta[0] == 5 {
        return Err(Error::Last);
    }
    let mut u = [0; 20];
    u[19] = meta[0];
    Ok(u)
}

#[cfg(upper)]
static EMPTY: std::sync::LazyLock<Account> = std::sync::LazyLock::new(|| Account {
    head: [0; 7],
    word: 0,
    class: 4,
});
#[cfg(upper)]
fn account<'a>(map: &'a [u64; 20], user: &User) -> Option<&'a Account> {
    if map[0] == 1 {
        return None;
    }
    assert_eq!(map[2], user[19] as u64);
    Some(row(map[1] as u8))
}
#[cfg(not(upper))]
fn account<'a>(s: &'a State, user: &User) -> &'a Account {
    assert_eq!(s.meta[0], user[19]);
    row(s.meta[1])
}
fn row(class: u8) -> &'static Account {
    static TABLE: [Account; 6] = [
        const {
            Account {
                head: [0; 7],
                word: 0,
                class: 0,
            }
        },
        Account {
            head: [0; 7],
            word: 0,
            class: 1,
        },
        Account {
            head: [0; 7],
            word: 0,
            class: 2,
        },
        Account {
            head: [0; 7],
            word: 0,
            class: 3,
        },
        Account {
            head: [0; 7],
            word: 0,
            class: 4,
        },
        Account {
            head: [0; 7],
            word: 0,
            class: 5,
        },
    ];
    &TABLE[class as usize]
}
fn finish(s: &mut State, user: User, action: &[u64; 32]) -> Check {
    assert_eq!(s.meta[0], user[19]);
    assert_eq!(action, &[19; 32]);
    s.p0[0] += 1;
    if s.meta[3] != 0 {
        Err(Error::Last)
    } else {
        Ok(())
    }
}
fn fixture() -> State {
    let mut s = State {
        p0: [0; 27],
        meta: [0; 0x2aa - 0xd8],
        enabled: false,
        p1: [0; 0x7b8 - 0x2ab],
        portfolio: false,
        unified: 0,
        #[cfg(not(upper))]
        p2: [0; 0x42ac - 0x7ba],
        #[cfg(upper)]
        p2: [0; MAP - 0x7ba],
        #[cfg(upper)]
        map: [0; 20],
        #[cfg(upper)]
        rem: [0; 0x42ac - 0x968 - 160],
        disabled: false,
    };
    s.meta[2] = 7;
    s
}
fn run(s: &mut State) -> Reply {
    #[cfg(upper)]
    {
        s.map[1] = s.meta[1] as u64;
        s.map[2] = s.meta[0] as u64;
    }
    deploy(
        &Request {
            name: "venue".into(),
            action: [19; 32],
        },
        &[99; 20],
        s,
    )
}
#[test]
fn earlier_failures_skip_class() {
    let mut s = fixture();
    s.disabled = true;
    s.meta[0] = 5;
    s.meta[1] = 255;
    assert!(matches!(run(&mut s), Err(Error::Disabled)));
    s.disabled = false;
    assert!(matches!(run(&mut s), Err(Error::Last)));
    s.meta[0] = 1;
    assert!(matches!(
        run(&mut s),
        Err(Error::Invalid("deployment disabled"))
    ));
    assert_eq!(s.p0[0], 0);
}
#[test]
fn class_boundaries() {
    for class in 0..=5 {
        for (portfolio, unified, allowed) in [
            (false, 0, class < 3),
            (true, 0, class < 3 || class == 4),
            (false, 1, class != 4),
            (true, 1, true),
        ] {
            let mut s = fixture();
            s.meta[1] = class;
            s.portfolio = portfolio;
            s.unified = unified;
            let reply = run(&mut s);
            if allowed {
                assert!(matches!(reply, Ok(Resp::Done)))
            } else {
                assert!(matches!(reply, Err(Error::Class)))
            }
            assert_eq!(s.p0[0], u64::from(allowed));
        }
    }
}
#[test]
fn authorized_nonzero_deployer() {
    let mut s = fixture();
    s.meta[0] = 9;
    s.enabled = true;
    assert!(matches!(run(&mut s), Ok(Resp::Done)));
    s.meta[3] = 1;
    assert!(matches!(run(&mut s), Err(Error::Last)));
    assert_eq!(s.p0[0], 2);
}

#[cfg(upper)]
#[test]
fn absent_class_uses_fixture_default() {
    let mut s = fixture();
    s.map[0] = 1;
    assert!(matches!(run(&mut s), Err(Error::Class)));
    s.portfolio = true;
    assert!(matches!(run(&mut s), Ok(Resp::Done)));
}
