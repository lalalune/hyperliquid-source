use std::{
    io::stdin,
    net::{Ipv4Addr, SocketAddrV4},
};

fn hex(data: &[u8]) -> String {
    data.iter().map(|v| format!("{v:02x}")).collect()
}

fn main() {
    let ports: [u16; 7] = [4001, 4002, 4003, 4004, 4005, 3998, 3999];
    for line in stdin().lines() {
        let fields: Vec<u32> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [ip, _chain, state, split, index] = fields[..] else {
            panic!()
        };
        let addr = SocketAddrV4::new(Ipv4Addr::from(ip.to_le_bytes()), ports[index as usize]);
        let mut saved = [0; 8];
        saved[2..6].copy_from_slice(&addr.ip().octets());
        saved[6..].copy_from_slice(&addr.port().to_le_bytes());
        let mut linux = [0; 16];
        linux[..2].copy_from_slice(&2u16.to_ne_bytes());
        linux[2..4].copy_from_slice(&addr.port().to_be_bytes());
        linux[4..8].copy_from_slice(&addr.ip().octets());
        let deadline = 31 + if state == 0 { 5 } else { 60 };
        let flags = [state as u8, split as u8, index as u8, 1];
        println!(
            "{deadline} 123 {} {} {}",
            hex(&flags),
            hex(&saved),
            hex(&linux)
        );
    }
}
