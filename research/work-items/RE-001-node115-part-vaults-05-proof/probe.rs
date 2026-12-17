use std::io::{self, Read};
use weights::{MembershipSite, Movement};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut input = data.as_slice();
    while !input.is_empty() {
        let (header, rest) = input.split_at(30);
        let base = u64::from_le_bytes(header[..8].try_into().unwrap());
        let key = header[8..28].try_into().unwrap();
        let movement = if header[28] == 0 {
            Movement::Debit(key, 1)
        } else {
            Movement::Credit(key, 1)
        };
        let (ledger, rest) = rest.split_at(0x138);
        let (nodes, rest) = rest.split_at(header[29] as usize * 512);
        input = rest;
        let site = movement.membership_site(ledger, |ptr| {
            let i = ptr.checked_sub(base)? as usize;
            nodes.get(i..)?.get(..512)
        });
        match site {
            Some(MembershipSite::Empty) => println!("empty"),
            Some(MembershipSite::Present) => println!("hit"),
            Some(MembershipSite::Vacant { leaf, slot }) => println!("{leaf:x} {slot}"),
            None => println!("invalid"),
        }
    }
}
