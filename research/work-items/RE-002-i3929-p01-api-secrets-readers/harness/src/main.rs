use base::api_secrets::*;
use std::io::Read;

fn main() {
    io_company();
    std::hint::black_box((rows_chain as fn(_) -> _, rows_aws as fn(_) -> _, rows_ips as fn(_) -> _));
    let mut buf = Vec::new();
    std::io::stdin().read_to_end(&mut buf).unwrap();
    let s = String::from_utf8(buf.clone()).unwrap();
    match from_json_str(&s) { Ok(v) => println!("{:?}", v), Err(e) => println!("{}", e) }
    match from_msgpack(&buf) { Ok(v) => println!("{:?}", v), Err(e) => println!("{}", e) }
}
