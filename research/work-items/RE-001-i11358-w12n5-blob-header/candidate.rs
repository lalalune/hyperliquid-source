// SPDX-License-Identifier: MIT
// Independent semantic reconstruction of node #115 VA 0x5db6160.
use std::io::{self, BufRead};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version: u32,
    pub column_family: u32,
    pub compression: u8,
    pub ttl: bool,
    pub expiration: (u64, u64),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error { Size, Magic, Version }
impl Header {
    #[no_mangle]
    #[inline(never)]
    pub fn decode(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() != 30 { return Err(Error::Size); }
        self.version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        self.column_family = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        if bytes[..4] != [0x37, 0x8f, 0x24, 0] { return Err(Error::Magic); }
        if self.version != 1 { return Err(Error::Version); }
        self.compression = bytes[13];
        self.ttl = bytes[12] & 1 != 0;
        self.expiration = (
            u64::from_le_bytes(bytes[14..22].try_into().unwrap()),
            u64::from_le_bytes(bytes[22..30].try_into().unwrap()),
        );
        Ok(())
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut items = line.split_whitespace();
        let v: Vec<u64> = (0..6).map(|_| items.next().unwrap().parse().unwrap()).collect();
        let hex = items.next().unwrap();
        let bytes: Vec<u8> = if hex == "-" { Vec::new() } else {
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i+2],16).unwrap()).collect()
        };
        let mut h = Header { version:v[0] as u32, column_family:v[1] as u32,
            compression:v[2] as u8, ttl:v[3]!=0, expiration:(v[4],v[5]) };
        let err = h.decode(&bytes).err();
        let code = if err.is_some() { 2 } else { 0 };
        let message = match err {
            None => "OK",
            Some(Error::Size) => "Corruption: Error while decoding blob log header: Unexpected blob file header size",
            Some(Error::Magic) => "Corruption: Error while decoding blob log header: Magic number mismatch",
            Some(Error::Version) => "Corruption: Error while decoding blob log header: Unknown header version",
        };
        println!("{} {} {} {} {} {} {}|{}",code,h.version,h.column_family,h.compression,
            u8::from(h.ttl),h.expiration.0,h.expiration.1,message);
    }
}
