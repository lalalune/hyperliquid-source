use base::api_secrets::*;
use std::io::Read;

fn main() {
    base::company::keep();
    let mut buf = Vec::new();
    std::io::stdin().read_to_end(&mut buf).unwrap();
    #[cfg(feature = "art")]
    base::artifacts::exercise_all(&buf);
    let s = String::from_utf8(buf.clone()).unwrap();
    match from_json_str(&s) { Ok(v) => println!("{:?}", v), Err(e) => println!("{}", e) }
    match from_msgpack(&buf) { Ok(v) => println!("{:?}", v), Err(e) => println!("{}", e) }
}
