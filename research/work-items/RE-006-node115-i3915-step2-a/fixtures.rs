// Independent native projections of synthetic calls. No allocator shim or target code.
// Fields common to all three owners use the same fixtures.
use std::io::{self, BufRead};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

static DROPS: AtomicUsize = AtomicUsize::new(0);
unsafe fn dispose(error: &mut Error) {
    assert!(matches!(error, Error::Missing));
    DROPS.fetch_add(1, Relaxed);
}
unsafe fn position(house: &u64, user: Address, asset: u64) -> i64 {
    assert_eq!((*house, asset), (1, 10001));
    if user == [11; 20] {
        -31
    } else {
        assert_eq!(user, [29; 20]);
        47
    }
}

// One supplied success and one missing-token error. Pricing is outside this projection.
unsafe fn quote(bid: u32, asset: u64, price: u64, size: u64, exchange: &u64) -> Result<u64, Error> {
    assert_eq!((asset, price, *exchange), (10001, 41, 0));
    if bid == 1234 {
        Ok(u64::from(bid) + size)
    } else {
        assert_eq!(bid, 5678);
        Err(Error::Missing)
    }
}
unsafe fn quote_shifted(
    bid: u32,
    asset: u64,
    price: u64,
    size: u64,
    ex: &u64,
) -> Result<u64, Error> {
    assert_eq!(*ex, 1);
    unsafe { quote(bid, asset, price, size, &0) }
}
unsafe fn quote_central(
    bid: u32,
    asset: u64,
    price: u64,
    size: u64,
    ex: &u64,
) -> Result<u64, Error> {
    assert_eq!(*ex, 2);
    unsafe { quote(bid, asset, price, size, &0) }
}

fn terms(id: u8, count: i64) -> Option<Builder> {
    if count < 0 {
        return None;
    }
    let mut shares = Vec::with_capacity(6);
    for i in 0..count as u8 {
        shares.push(BuilderShare {
            builder: [id + i + 1; 20],
            share: 1000 * u64::from(id) + u64::from(i),
        });
    }
    Some(Builder {
        builder: [id; 20],
        fee: 10 * u64::from(id),
        shares,
    })
}

fn hex(v: &[u8]) -> String {
    v.iter().map(|b| format!("{b:02x}")).collect()
}
fn optional(n: Option<u64>) -> String {
    n.map_or("-".into(), |i| i.to_string())
}

fn show(r: &Record, input: &Option<Builder>) -> String {
    assert!(r.state.is_none());
    let client = r.client.map_or("-".into(), |id| hex(&id));
    let mut s = format!(
        "{} {} {} {} {} {}",
        hex(&r.user),
        r.before.unwrap(),
        r.oid,
        optional(r.extra),
        optional(r.priority),
        client
    );
    if let Some(b) = &r.builder {
        assert_ne!(b.shares.as_ptr(), input.as_ref().unwrap().shares.as_ptr());
        s += &format!(
            " {} {} {} {}",
            hex(&b.builder),
            b.fee,
            b.shares.capacity(),
            b.shares.len()
        );
        for share in &b.shares {
            s += &format!(" {} {}", hex(&share.builder), share.share);
        }
    } else {
        s += " -";
    }
    s
}

fn main() {
    for line in io::stdin().lock().lines() {
        let args: Vec<i64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [owner, side, m, t, bid, margin, limit, price] = args[..] else {
            panic!("case")
        };
        let side = side as usize;
        let price = price as u64;
        let owner = owner as u64;
        let maker = Order {
            prefix: [0; 15],
            builder: terms(41, m),
            other: [0; 17],
            client: Some([81; 16]),
            side: if side == 0 { Side::Ask } else { Side::Bid },
            tail: [0; 29],
            oid: 101,
            user: [11; 20],
            rest: [0; 4],
        };
        let incoming = terms(61, t);
        let mut users = [maker.user; 2];
        users[side] = [29; 20];
        let lots = 9.min(limit as u64);
        let priority = if bid < 0 { None } else { Some(bid as u32) };
        let args = Context {
            users: &users,
            house: &1,
            asset: &10001,
            maker: &maker,
            priority: &priority,
            price: &price,
            size: &lots,
            exchange: &owner,
            oid: &202,
            extra: &Some(345),
            client: &Some([91; 16]),
            builder: &incoming,
        };
        let rows = match owner {
            0 => ordinary(&args),
            1 => shifted(&args),
            2 => pair::<2>(&args),
            _ => unreachable!(),
        };
        let text =
            [0, 1].map(|i| show(&rows[i], if i == side { &incoming } else { &maker.builder }));
        let product = price.checked_mul(lots).filter(|&x| x < i64::MAX as u64);
        // Mirror the caller's two decisions around this pair, including reason precedence.
        let passed = |i: usize| margin & (1 << (8 * i)) != 0;
        let outcome = if product.is_none() {
            "product-stop".into()
        } else {
            let (reason, remaining) = if lots < 9 { (4, lots) } else { (27, 12) };
            if !passed(1 - side) {
                format!("reject 0 {reason} {remaining}")
            } else if !passed(side) {
                "reject 3 3 0".into()
            } else {
                format!("fill 3 {reason} {remaining} {lots} {}", product.unwrap())
            }
        };
        let mut released = Vec::new();
        if !outcome.starts_with("fill") {
            for (i, r) in rows.iter().enumerate() {
                if let Some(b) = &r.builder {
                    let n = b.shares.capacity() * std::mem::size_of::<BuilderShare>();
                    if n > 0 {
                        released.push(format!("{i}/{n}"));
                    }
                }
            }
        }
        drop(rows);
        println!(
            "{} | {} | {} | {} | {}",
            text[0],
            text[1],
            outcome,
            DROPS.swap(0, Relaxed),
            released.join(",")
        );
    }
}
