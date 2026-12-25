//! Compare native length arithmetic with the owned TWAP encoder on small inputs.
#[path = "../native_string.rs"]
mod native_string;
use native_string::StringPlan;
use node115_twap_action_wire::{Details, Error, Mode, Order, Trigger, order};

fn check_order(n: usize, header: &[u8]) {
    // Include non-ASCII input so byte and character counts differ.
    let text = "é".repeat(n / 2) + if n % 2 == 1 { "!" } else { "" };
    for mode in [Mode::Array, Mode::Map] {
        let v = Order {
            asset: 0,
            b: false,
            quantity: 0,
            r: false,
            m: 0,
            t: false,
            details: Some(Details {
                t: Some(Trigger { p: &text, a: true }),
                s: Some(&text),
            }),
        };
        let wire = order(v, mode).unwrap();
        let (prefix, middle): (&[u8], &[u8]) = match mode {
            Mode::Array => (b"\x92\x92", b"\xc3"),
            Mode::Map => (b"\xa7details\x82\xa1t\x82\xa1p", b"\xa1a\xc3\xa1s"),
        };
        let tail = [
            prefix,
            header,
            text.as_bytes(),
            middle,
            header,
            text.as_bytes(),
        ]
        .concat();
        assert!(wire.ends_with(&tail), "{mode:?} length {n}");
    }
}

fn main() {
    for arg in std::env::args().skip(1) {
        let n = arg.parse().unwrap();
        let plan = StringPlan::native(n);
        let policy = match plan.checked_header() {
            Ok(h) if h == plan.header() => "ok",
            Err(Error::StringTooLong) => "reject",
            _ => panic!("unexpected header policy"),
        };
        if n <= 65537 {
            check_order(n as usize, plan.header());
        }
        print!("{} ", plan.payload_len());
        for b in plan.header() {
            print!("{b:02x}");
        }
        println!(" {policy}");
    }
}
