// Offline differential probe. Only independently compiled Rust is executed.
#![forbid(unsafe_code)]
extern crate self as node115_event_context_id;
use linked::events::{record, Context, Event, Record, Time};
pub use linked::identifier::event_context;
use linked::parse::{Meta, TokenInfo};
use std::mem::{offset_of, size_of};
#[path = "../../../../src/node115-event-context-id/ledger_record.rs"]
mod ledger_record;
use ledger_record::{write_record, Capture, Outcome};

fn main() {
    assert_eq!(
        (
            size_of::<Record>(),
            offset_of!(Record, event),
            offset_of!(Record, hash),
            offset_of!(Record, time)
        ),
        (248, 0, 200, 232)
    );
    let scales = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let mut ctx = Context {
        tag: 1,
        a: 19,
        b: 0x123456789,
        pad10: [0; 3],
        pad30: [0; 6],
        time: Time([11, 22, 33]),
    };
    let mut bytes = [0; 108];
    bytes[8..16].copy_from_slice(&ctx.a.to_le_bytes());
    bytes[40..48].copy_from_slice(&ctx.b.to_le_bytes());
    for (i, t) in ctx.time.0.iter().enumerate() {
        bytes[96 + i * 4..100 + i * 4].copy_from_slice(&t.to_le_bytes());
    }
    let mut meta = Meta {
        pad00: [0; 3],
        token_infos: vec![TokenInfo {
            pad00: [0; 9],
            sz_decimals: 33,
            wei_decimals: 0,
            pad4a: [0; 270],
        }],
    };
    let mut count = 0;
    for scale in 0..=255u8 {
        let i = scale as usize * 8;
        let divisor = f64::from_le_bytes(scales[i..i + 8].try_into().unwrap());
        meta.token_infos[0].wei_decimals = scale;
        let mut tokens = [[0; 344]];
        tokens[0][73] = scale;
        for amount in [
            0u64,
            1,
            (1 << 53) - 1,
            1 << 53,
            (1 << 53) + 1,
            (1 << 53) + 3,
            1 << 63,
            u64::MAX,
        ] {
            for tag in [1, 0x101u32] {
                ctx.tag = tag;
                bytes[..4].copy_from_slice(&tag.to_le_bytes());
                for flag in [false, true] {
                    let mode = scale % 5;
                    let from = [0x12; 20];
                    let to = [0xe7; 20];
                    let records = [
                        record::first(&ctx, &meta, mode, amount, 0, from),
                        record::second(&ctx, mode, amount, 0, to, from, flag, &meta),
                        record::third(&ctx, amount, 0, from, mode, flag, &meta),
                    ];
                    for (k, r) in records.into_iter().enumerate() {
                        let mut row = [0; 74];
                        let a = if k == 0 { 16 } else { 0 };
                        row[a..a + 8].copy_from_slice(&amount.to_le_bytes());
                        row[32..52].copy_from_slice(&from);
                        row[52..72].copy_from_slice(&to);
                        let m = if k == 1 { 72 } else { 52 };
                        row[m] = mode;
                        row[m + 1] = flag as u8;
                        let input = match k {
                            0 => Capture::First(row[..53].try_into().unwrap()),
                            1 => Capture::Second(&row),
                            _ => Capture::Third(row[..54].try_into().unwrap()),
                        };
                        let mut out = [0xdd; 248];
                        assert_eq!(
                            write_record(0, input, &bytes, &tokens, &mut out),
                            Outcome::Sent
                        );
                        let mut expected = [0xdd; 248];
                        let (kind, value, user) = match r.event {
                            Event::First { amount, user } => (0, amount, user),
                            Event::Second {
                                amount,
                                from,
                                to,
                                flag,
                            } => {
                                expected[36..56].copy_from_slice(&to);
                                expected[56] = flag as u8;
                                (1, amount, from)
                            }
                            Event::Third { amount, user, flag } => {
                                expected[36] = flag as u8;
                                (2, amount, user)
                            }
                            _ => unreachable!(),
                        };
                        assert_eq!(value.to_bits(), (amount as f64 / divisor).to_bits());
                        expected[..8].copy_from_slice(&(i64::MIN + kind).to_le_bytes());
                        expected[8..16].copy_from_slice(&value.to_le_bytes());
                        expected[16..36].copy_from_slice(&user);
                        expected[200..232].copy_from_slice(&r.hash);
                        for (j, t) in r.time.0.iter().enumerate() {
                            expected[232 + 4 * j..236 + 4 * j].copy_from_slice(&t.to_le_bytes());
                        }
                        assert_eq!(out, expected);
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 24576);
    println!(
        "PASS {count} records, all 256 target scale entries, 8 amounts, 2 tags, 2 flags, 3 layouts"
    );
}
