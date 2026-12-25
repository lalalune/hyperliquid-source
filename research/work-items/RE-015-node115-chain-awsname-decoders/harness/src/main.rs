use alloc_dep as _;
use std::io::Read;

fn main() {
    std::hint::black_box(base::json_company as fn(_) -> _);
    let mut buf = Vec::new();
    std::io::stdin().read_to_end(&mut buf).unwrap();
    let s = String::from_utf8_lossy(&buf).into_owned();
    println!("{:?}", base::chain_json(&s).map_err(|e| e.to_string()));
    println!("{:?}", base::aws_json(&s).map_err(|e| e.to_string()));
    println!("{:?}", l1::json(&s).map_err(|e| e.to_string()));
    println!("{:?}", l1::msgpack(&buf).map_err(|e| e.to_string()));
    println!("{:?}", l1::tagged_json(&s).map_err(|e| e.to_string()));
    println!("{:?}", l1::untagged_json(&s).map_err(|e| e.to_string()));
    println!("{:?}", l1::tagged_msgpack(&buf).map_err(|e| e.to_string()));
    println!("{:?}", l1::untagged_msgpack(&buf).map_err(|e| e.to_string()));
}
