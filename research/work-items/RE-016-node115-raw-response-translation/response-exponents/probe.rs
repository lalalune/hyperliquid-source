use node115_raw_response_translation::{
    collect::{Content, Halt, before_selection},
    value::Stop,
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let hex = line.unwrap();
        let buf: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        match before_selection(&buf) {
            Ok((rows, at)) => {
                assert_eq!(rows.len(), 1);
                let (tag, bits) = match rows[0].1 {
                    Content::Unsigned(x) => (4, x),
                    Content::Signed(x) => (8, x as u64),
                    Content::FloatBits(x) => (10, x),
                    _ => panic!(),
                };
                println!("{tag} {at} {bits:016x}");
            }
            Err(Halt::BeforeFloat {
                negative,
                magnitude,
                cursor,
            }) => println!("pause {cursor} {} {magnitude}", u8::from(negative)),
            Err(Halt::Value(Stop::Syntax { code, cursor })) => println!("error {cursor} {code}"),
            other => panic!("{other:?}"),
        }
    }
}
