//! Ordered #115 fill-side user effects, one sweep per input line.
use exchange::{
    assets::{
        qtys::{OverflowKind, RecordingOverflowSink},
        PerpAsset, Side,
    },
    clock::ExchangeTime,
    perp_fill_margin::{FillParticipant, PerpFill},
    perp_fill_size::PerpFillUsers,
    trading::OrderError,
};
use std::io::{self, BufRead};

fn address(i: i128) -> [u8; 20] {
    let mut user = [0; 20];
    user[0] = (i / 10) as u8;
    user[19] = (i % 10) as u8;
    user
}

fn main() {
    'batch: for line in io::stdin().lock().lines() {
        let fields: Vec<i128> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let mut sink = RecordingOverflowSink::default();
        let mut users = PerpFillUsers::default();
        assert_eq!(2 + 5 * fields[1] as usize, fields.len());
        for f in fields[2..].chunks_exact(5) {
            let fill = PerpFill {
                sides: std::array::from_fn(|i| FillParticipant {
                    user: address(f[i]),
                    before: f[i + 2] as i64,
                    oid: i as u64,
                    client_id: None,
                    builder: None,
                }),
                asset: PerpAsset(0),
                price: 1,
                lots: f[4] as u64,
                notional: f[4] as u64,
                time: ExchangeTime::MAX,
                taker_side: Side::Ask,
            };
            match users.record(&fill, &mut sink) {
                Err(OrderError::InvalidLayout) => {
                    println!("invalid");
                    continue 'batch;
                }
                result => result.unwrap(),
            }
        }
        if fields[0] >= 0 {
            users.record_rest(address(fields[0]), true);
        }
        assert!(sink
            .events
            .iter()
            .all(|kind| *kind == OverflowKind::SignedAdd));
        print!("{}", sink.events.len());
        for set in [users.affected, users.closed_or_flipped] {
            print!(" {}", set.len());
            for user in set {
                print!(" ");
                for b in user {
                    print!("{b:02x}");
                }
            }
        }
        println!();
    }
}
