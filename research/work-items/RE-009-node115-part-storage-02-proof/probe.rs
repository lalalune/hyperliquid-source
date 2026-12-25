use node115_db_hub_byte_key::image::checkpoint_object;
use std::io::{self, Read};

fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let (hub, nodes) = bytes.split_at(40);
    for low in 0..256 {
        let result = checkpoint_object(hub, 0x100000, nodes, 0xdead_be00 | low, 2);
        println!("{}", result.unwrap().unwrap_or(0));
    }
}
