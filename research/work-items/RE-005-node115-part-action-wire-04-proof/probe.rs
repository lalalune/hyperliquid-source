use node115_action_any_reader::{deserialize_any_with_numbers, CalleeResult, VisitorKnob};
use std::io::{self, BufRead};

fn main() {
    let old = node115_action_any_reader::deserialize_any(
        &[0xca],
        None,
        7,
        0,
        VisitorKnob {
            result: CalleeResult::Ok,
            remaining: None,
            depth_after: None,
        },
    );
    println!("Original boundary ca {old:?}");
    for line in io::stdin().lock().lines() {
        let row = line.unwrap();
        let fields: Vec<_> = row
            .split_whitespace()
            .map(|s| s.parse::<u8>().unwrap())
            .collect();
        let peek = (fields[0] == 1).then_some((fields[2], 0x55));
        let input = &fields[2 + fields[0] as usize..];
        let knob = VisitorKnob {
            result: if fields[1] == 1 {
                CalleeResult::Err
            } else {
                CalleeResult::Ok
            },
            remaining: None,
            depth_after: Some(0),
        };
        let (out, value) = deserialize_any_with_numbers(input, peek, 7, 0, knob);
        println!(
            "{} {} {} {:?} {:?}",
            out.input_position, out.depth, out.peek_consumed, out.result, value
        );
    }
}
