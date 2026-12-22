// MIT. Normal-return projection for the two archive hash tables.
use std::io::{self, BufRead};

#[derive(Debug)]
enum Tracking {
    Disabled,
    Entry { tag: u64, count: u64 },
}

fn vacant(prefix: &[u8], rows: &[&[u8]]) -> Tracking {
    let mut count = 0u64;
    for _ in rows.iter().take_while(|row| row.starts_with(prefix)) {
        count = count.saturating_add(1);
    }
    // For both archive kinds exact and suffix-only runs select tag zero.
    Tracking::Entry { tag: 0, count }
}

fn submit_after_put(state: &Tracking) -> bool {
    match state {
        Tracking::Disabled => true,
        Tracking::Entry { tag, .. } => match tag {
            0 => false,
            1 | 2 => true, // tag 2 adds zero to the stored count
            _ => unreachable!(),
        },
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let kind: u8 = fields.next().unwrap().parse().unwrap();
        assert!(matches!(kind, 21 | 22));
        let case = fields.next().unwrap();
        let state = match case {
            "fresh" => Tracking::Disabled,
            "occupied" => Tracking::Entry {
                tag: fields.next().unwrap().parse().unwrap(),
                count: fields.next().unwrap().parse().unwrap(),
            },
            "vacant" => {
                let rows: Vec<_> = fields.map(str::as_bytes).collect();
                vacant(b"ab", &rows)
            }
            _ => unreachable!(),
        };
        let (tag, count) = match state {
            Tracking::Disabled => (-1, 0),
            Tracking::Entry { tag, count } => (tag as i64, count),
        };
        println!("{tag} {count} {}", u8::from(submit_after_put(&state)));
    }
}
