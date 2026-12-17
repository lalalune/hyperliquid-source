use node115_nonce_key_decode::sequence::pending::read_set;
use std::{
    io::{self, BufRead},
    num::NonZeroI32,
};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.splitn(3, ' ');
        let mode = parts.next().unwrap().parse().unwrap();
        let depth = parts.next().unwrap().parse().unwrap();
        let input = parts.next().unwrap().as_bytes();
        match read_set(input, mode, depth, &mut Vec::new(), |s| {
            let mut fields = std::str::from_utf8(s).ok()?.split('/');
            Some((
                NonZeroI32::new(fields.next()?.parse().ok()?)?,
                fields.next()?.parse().ok()?,
                fields.next()?.parse().ok()?,
            ))
        }) {
            Err(e) => println!("{e:?}"),
            Ok((items, n)) => {
                print!("{n}");
                for (key, (a, b, c)) in items {
                    print!(" {}:{a}/{b}/{c}", key[19]);
                }
                println!();
            }
        }
    }
}
