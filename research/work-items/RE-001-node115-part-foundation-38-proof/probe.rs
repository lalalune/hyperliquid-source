use scanner::skip_string;

fn check(input: &[u8]) {
    let mut pos = 1;
    let result = skip_string(input, &mut pos);
    println!("{} {pos}", result.err().map_or(0, |err| err.code));
}

fn main() {
    for b in 0..=255 {
        let mut input = *b"\"\\?0000\"tail";
        input[2] = b;
        check(&input);
    }
    for index in 3..7 {
        for b in 0..=255 {
            let mut input = *b"\"\\u0000\"tail";
            input[index] = b;
            check(&input);
        }
    }
    for unit in 0xd800..=0xdfff {
        check(format!("\"\\u{unit:04x}\"tail").as_bytes());
    }
}
