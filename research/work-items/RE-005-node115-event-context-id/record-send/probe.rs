#[path = "../../../../src/node115-event-context-id/ledger_send.rs"]
mod projection;
use projection::{deliver, Delivery::*};

fn main() {
    let mut count = 0;
    let sign = 1u64 << 63;
    let mut state = [0xa5; 0xb69];
    let record = std::array::from_fn(|n| n as u8);
    let first = [0x44; 12];
    for cap in [0, 1, 3, sign - 1, sign, sign + 1, sign + 2, u64::MAX] {
        for len in [0u64, 1, 2, 3, sign - 1] {
            for date in [0u32, 1, 256, 1 << 31] {
                for delay in [0, 1, 255] {
                    state[0x848..0x850].copy_from_slice(&cap.to_le_bytes());
                    state[0x858..0x860].copy_from_slice(&len.to_le_bytes());
                    state[0xb50..0xb68]
                        .copy_from_slice(&std::array::from_fn::<_, 24, _>(|i| i as u8 + 50));
                    state[0xb58..0xb5c].copy_from_slice(&date.to_le_bytes());
                    state[0xb68] = delay;
                    let mut out = [0xda; 280];
                    let mut called = false;
                    let route = deliver(
                        &state,
                        first,
                        &record,
                        |late| {
                            called = true;
                            assert_eq!(late, delay != 0);
                            [if late { 0x33 } else { 0x22 }; 12]
                        },
                        &mut out,
                    );
                    // cmovs selects the XOR result only for negative capacity.
                    let selector = if (cap as i64) < 0 { sign ^ cap } else { 1 };
                    let expected = match selector {
                        0 => Line(first),
                        1 => Append {
                            index: len,
                            grow: len == cap,
                        },
                        _ if date == 0 => NoBlockTime,
                        _ => Group,
                    };
                    assert_eq!(route, expected);
                    assert_eq!(called, route == Group);
                    if called {
                        let mut frame = [0xda; 0x148];
                        frame[0x30..0x128].copy_from_slice(&record);
                        frame[0x130..0x13c].fill(if delay == 0 { 0x22 } else { 0x33 });
                        frame[0x13c..].copy_from_slice(&state[0xb58..0xb64]);
                        frame[0x128..0x130].copy_from_slice(&state[0xb50..0xb58]);
                        assert_eq!(&out, &frame[0x30..]);
                    } else {
                        assert_eq!(out, [0xda; 280]);
                    }
                    count += 1;
                }
            }
        }
    }
    println!("PASS {count} routing, growth, lazy clock and group image cases");
}
