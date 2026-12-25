#![forbid(unsafe_code)]
//! Compact order action body, node #115 0x36ac420.
//!
//! u32 grouping | builder kind (0 none, 2 one builder, 3 builder and shares) | order rows to the end.
//! Integers are big-endian. A builder and a share are a 20-byte address followed by a u64.
mod row;
pub use grouping::Grouping;
pub use row::{Order, OrderType, Tif, Tpsl, Trigger};
use row::decode_order;
use wire_error::Error;

pub struct Share {
    pub share: u64,
    pub address: [u8; 20],
}
pub struct Builder {
    pub shares: Vec<Share>,
    pub fee: u64,
    pub address: [u8; 20],
}
pub struct Orders {
    pub rows: Vec<Order>,
    pub builder: Option<Builder>,
    pub grouping: Grouping,
}

fn take<const N: usize>(b: &[u8]) -> Result<(&[u8; N], &[u8]), Error> {
    b.split_first_chunk::<N>().ok_or(Error::V131)
}

fn take_byte(b: &[u8]) -> Result<(u8, &[u8]), Error> {
    let (a, r) = b.split_first().ok_or(Error::V130)?;
    Ok((*a, r))
}

fn pair(b: &[u8]) -> Result<(Share, &[u8]), Error> {
    let (address, b) = take::<20>(b)?;
    let (share, b) = take::<8>(b)?;
    Ok((Share { address: *address, share: u64::from_be_bytes(*share) }, b))
}

fn shares(b: &[u8]) -> Result<(Vec<Share>, &[u8]), Error> {
    let (n, mut b) = take_byte(b)?;
    if n == 0 {
        return Err(Error::V177);
    }
    let mut shares = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let (share, r) = pair(b)?;
        b = r;
        shares.push(share);
    }
    Ok((shares, b))
}

fn builder(kind: u8, b: &[u8]) -> Result<(Option<Builder>, &[u8]), Error> {
    match kind {
        0 => Ok((None, b)),
        2 => {
            let (p, b) = pair(b)?;
            Ok((Some(Builder { address: p.address, fee: p.share, shares: Vec::new() }), b))
        }
        3 => {
            let (p, b) = pair(b)?;
            let (shares, b) = shares(b)?;
            Ok((Some(Builder { address: p.address, fee: p.share, shares }), b))
        }
        _ => Err(Error::V177),
    }
}

#[inline(never)]
pub fn decode_body(bytes: &[u8]) -> Result<Orders, Error> {
    let (g, b) = take::<4>(bytes)?;
    let grouping = grouping::grouping(u32::from_be_bytes(*g))?;
    let (&kind, b) = b.split_first().ok_or(Error::V130)?;
    let (builder, mut b) = builder(kind, b)?;
    let mut rows = Vec::new();
    while !b.is_empty() {
        let Some(&flag) = b.get(20) else { return Err(Error::V131) };
        // 21 bytes, plus 8 for a trigger price, plus 16 for a cloid. As a separate function this
        // changes the generated body.
        let trigger = match flag >> 2 & 15 { 4 | 5 | 6 | 7 => true, _ => false };
        let cloid = flag >> 6 & 1 != 0;
        let n = 21 + match (trigger, cloid) { (false, false) => 0, (true, false) => 8, (false, true) => 16, (true, true) => 24 };
        let (row, rest) = b.split_at_checked(n).ok_or(Error::V131)?;
        rows.push(decode_order(row)?);
        b = rest;
    }
    Ok(Orders { rows, builder, grouping })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(grouping: u32, tail: &[u8]) -> Vec<u8> {
        let mut out = grouping.to_be_bytes().to_vec();
        out.extend_from_slice(tail);
        out
    }

    fn row(bits: u8, trigger: bool, cloid: bool) -> Vec<u8> {
        let mut out = 7u32.to_be_bytes().to_vec();
        out.extend_from_slice(&123u64.to_be_bytes());
        out.extend_from_slice(&456u64.to_be_bytes());
        out.push(bits << 2 | (cloid as u8) << 6 | 1);
        if trigger { out.extend_from_slice(&789u64.to_be_bytes()); }
        if cloid { out.extend_from_slice(&[0xab; 16]); }
        out
    }

    #[test]
    fn grouping_limits() {
        for (n, g) in [(0, Grouping::Na), (1, Grouping::NormalTpsl), (2, Grouping::PositionTpsl), (3, Grouping::P(0)), (100_000_003, Grouping::P(100_000_000))] {
            assert_eq!(decode_body(&body(n, &[0])).ok().unwrap().grouping, g);
        }
        for n in [100_000_004, u32::MAX] {
            assert!(matches!(decode_body(&body(n, &[0])), Err(Error::V181)));
        }
    }

    #[test]
    fn rows_of_every_length() {
        let mut tail = vec![0];
        for (bits, t, c) in [(1, false, false), (4, true, false), (2, false, true), (7, true, true)] { tail.extend(row(bits, t, c)); }
        assert_eq!(tail.len(), 1 + 21 + 29 + 37 + 45);
        let o = decode_body(&body(0, &tail)).ok().unwrap();
        assert_eq!(o.rows.iter().map(|r| (r.asset, r.limit_px, r.sz, r.is_buy, r.cloid.is_some())).collect::<Vec<_>>(),
            [(7, 123, 456, true, false), (7, 123, 456, true, false), (7, 123, 456, true, true), (7, 123, 456, true, true)]);
        for cut in [1, 16, 44] { assert!(matches!(decode_body(&body(0, &tail[..tail.len() - cut])), Err(Error::V131))); }
    }

    #[test]
    fn builders() {
        let one = [&[2u8][..], &[0x11; 20], &9u64.to_be_bytes()].concat();
        let b = decode_body(&body(1, &one)).ok().unwrap().builder.unwrap();
        assert_eq!((b.fee, b.address, b.shares.len()), (9, [0x11; 20], 0));
        let two = [&[3u8][..], &[0x11; 20], &9u64.to_be_bytes(), &[1], &[0x22; 20], &5u64.to_be_bytes()].concat();
        let b = decode_body(&body(1, &two)).ok().unwrap().builder.unwrap();
        assert_eq!((b.fee, b.shares[0].share, b.shares[0].address), (9, 5, [0x22; 20]));
        let none = [&[3u8][..], &[0x11; 20], &9u64.to_be_bytes(), &[0]].concat();
        assert!(matches!(decode_body(&body(1, &none)), Err(Error::V177)));
        assert!(matches!(decode_body(&body(1, &[1])), Err(Error::V177)));
        assert!(matches!(decode_body(&body(1, &[])), Err(Error::V130)));
        assert!(matches!(decode_body(&two[..3]), Err(Error::V131)));
    }
}
