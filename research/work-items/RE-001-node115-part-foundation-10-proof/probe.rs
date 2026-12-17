// Appended to each source unit in work/ to observe private, untrimmed lengths.
extern crate std;
use std::{format, io::BufRead, println, string::String, vec::Vec};

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split('\t');
        let entry = fields.next().unwrap();
        let hex = fields.next().unwrap();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let offset = |s: &[u8]| s.as_ptr() as usize - bytes.as_ptr() as usize;
        let mut iter = Body::new(&bytes);
        if entry == "as_path" {
            let view = iter.remaining();
            assert_eq!(iter.end, bytes.len());
            println!("off={} len={}", offset(view), view.len());
        } else if entry == "parse_back" {
            let (start, count) = iter.last(iter.end);
            println!("consumed={count} off={start} len={}", iter.end - start);
        } else {
            let mut steps = Vec::<String>::new();
            loop {
                let component = iter.next_back();
                let tag = match component {
                    Some(Component::Normal(s)) => format!("Normal@{}+{}", offset(s), s.len()),
                    Some(Component::Parent) => String::from("ParentDir"),
                    None => String::from("None"),
                    other => format!("{other:?}"),
                };
                steps.push(format!("{tag} len={}", iter.end));
                if component.is_none() || entry == "next_back" {
                    break;
                }
            }
            println!("{}", steps.join("|"));
        }
    }
}
