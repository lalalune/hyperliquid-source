//! Selected first-poll projection. All pointers and unrelated fields stay opaque.
use node115_db::db_home::latest_end_height;
use std::{
    io::{self, BufRead},
    path::Path,
};

#[derive(Debug, PartialEq)]
pub enum Admission {
    OtherPoll,
    AlternateChild,
    Disabled(u64),
    Unavailable(u64),
    Proceed(u64),
    Invalid { requested: u64, last: u64 },
}

/// Project only the entry state, assuming intervening constructors succeed.
pub fn admit(parent: &[u8], replica_root: &Path) -> Result<Admission, &'static str> {
    use Admission::*;
    let prefix = parent.get(..0x22).ok_or("short parent")?;
    if prefix[0x21] != 0 {
        return Err("outside initial poll");
    }
    if prefix[0] == 2 {
        return Ok(OtherPoll);
    }
    if prefix[0] & 1 != 0 {
        return Ok(AlternateChild);
    }
    let requested = u64::from_le_bytes(prefix[8..16].try_into().unwrap());
    if prefix[1] != 1 {
        return Ok(Disabled(requested));
    }
    Ok(match latest_end_height(replica_root) {
        Err(_) => Unavailable(requested),
        Ok(last) if requested < last => Invalid { requested, last },
        Ok(_) => Proceed(requested),
    })
}

// Offline fixture driver. Each line carries one synthetic parent prefix in hex.
fn main() {
    let root = std::env::args_os().nth(1).unwrap();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let data: Vec<_> = line
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        match admit(&data, Path::new(&root)) {
            Ok(Admission::Invalid { requested, last }) => {
                println!("invalid starting height={requested} last_applied_height={last}")
            }
            Ok(result) => println!("{result:?}"),
            Err(reason) => println!("{reason}"),
        }
    }
}
