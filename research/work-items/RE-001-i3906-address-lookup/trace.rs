//! Offline matrix over local, override, reply and cached text inputs.
#[path = "../../../src/node115-base/tests/support/address_inputs.rs"]
mod address_inputs;
use address_inputs::Scenario;
use node115_base::address_lookup::addresses;

fn main() {
    let replies = [
        None,
        Some("192.0.2.10"),
        Some("192.0.2.1"),
        Some("255.255.255.255"),
        Some("192.0.2.1x"),
        Some("01.2.3.4"),
        Some("255.255.255.2550"),
        Some("::1"),
    ];
    let cached = [None, Some(""), Some("old\naddress")];
    for local in [false, true] {
        for (over, text) in [None, Some(""), Some("literal"), Some("::1")]
            .into_iter()
            .enumerate()
        {
            let cases = if text.is_some() {
                1
            } else {
                replies.len().pow(3) * cached.len()
            };
            for case in 0..cases {
                let mut input = Scenario::default();
                if !local {
                    input.local = None;
                }
                input.text = text;
                input.cached = cached[case % cached.len()];
                let n = case / cached.len();
                input.replies = std::array::from_fn(|i| {
                    replies[n / replies.len().pow(i as u32) % replies.len()]
                });
                let (first, second) = addresses(&mut input);
                println!(
                    "[{local},{over},{case},{first:?},{second:?},{:?}]",
                    input.events
                );
            }
        }
    }
}
