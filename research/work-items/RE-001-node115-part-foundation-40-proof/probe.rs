use node115_character::{CharRequest, write_char};
use std::io::{self, BufRead};

fn main() {
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let mut fields = row.split_whitespace().map(|s| s.parse::<u32>().unwrap());
        let c = char::from_u32(fields.next().unwrap()).unwrap();
        let mut flag = fields.next().unwrap() as u8;
        let mut events = String::new();
        let result = write_char(c, &mut flag, |f, req| {
            match req {
                CharRequest::Indent(b) => {
                    events.push_str(&format!(" i{}@{}", u32::from_le_bytes(*b), f))
                }
                CharRequest::Character(c) => events.push_str(&format!(" c{}@{}", c as u32, f)),
            }
            let status = fields.next().unwrap();
            let edit = fields.next().unwrap();
            if edit < 256 {
                *f = edit as u8;
            }
            status as u8
        });
        println!("{result} {flag}{events}");
    }
}
