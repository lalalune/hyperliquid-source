#![forbid(unsafe_code)]

use exchange::bole_position::{check_min_notional, Leg, LegFault, Position, UserPositions};
use exchange::bole_reserve::ReserveRecord;
use exchange::token_scaling::{ScalingError, TokenDecimals};
use std::collections::VecDeque;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let values: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [tree, n, head, key, borrow, a, b, ia, ib, price, size, wei, count] =
            <[u64; 13]>::try_from(values).unwrap();
        let rows: Vec<_> = (0..n)
            .map(|i| {
                let token = i * 2;
                let (bs, ss) = if token == key { (a, b) } else { (i + 1, i + 3) };
                (
                    token,
                    Position {
                        borrow: Leg {
                            carried: !i,
                            shares: bs,
                        },
                        supply: Leg {
                            carried: i + 7,
                            shares: ss,
                        },
                    },
                )
            })
            .collect();
        let map = if tree != 0 {
            UserPositions::Large(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::with_capacity(n as usize);
            let cut = (n - head) as usize;
            ring.extend(rows[cut..].iter().copied());
            ring.extend(rows[..cut].iter().copied());
            ring.drain(..head as usize);
            ring.extend(rows[cut..].iter().copied());
            assert_eq!(ring.as_slices().1.len(), head as usize);
            UserPositions::Small(ring)
        };
        let decimals = TokenDecimals {
            sz_decimals: size as u8,
            wei_decimals: wei as u8,
        };
        let tokens = vec![decimals; count as usize];
        let mut reserve = ReserveRecord([0; 0xb0]);
        for (offset, v) in [(0x10, price), (0x58, ia), (0x78, ib)] {
            reserve.0[offset..offset + 8].copy_from_slice(&v.to_le_bytes());
        }
        match check_min_notional(&map, key, borrow != 0, &reserve, &tokens) {
            Ok(result) => println!("{}", result as u8),
            Err(LegFault::ZeroOraclePrice) => println!("divide"),
            Err(LegFault::Metadata(ScalingError::InvalidDecimalDifference)) => println!("power"),
            Err(LegFault::Metadata(ScalingError::TokenIndexOutOfBounds { index, len })) => {
                assert_eq!((index, len), (key as usize, count as usize));
                println!("index");
            }
        }
    }
}
