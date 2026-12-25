#![forbid(unsafe_code)]
use std::io::{self, BufRead};

// Finite fixtures contain at most one entry in each map.
fn reverse(
    token: u64,
    index: Option<(u64, u64)>,
    row: Option<(u64, [u64; 2])>,
) -> Result<Option<(u64, u64)>, u8> {
    let Some((_, id)) = index.filter(|&(k, _)| k == token) else {
        return Ok(None);
    };
    let (_, sides) = row.filter(|&(k, _)| k == id).ok_or(4)?;
    let side = sides.iter().position(|&k| k == token).ok_or(2)?;
    Ok(Some((id, side as u64)))
}

fn wire(pair: u64, lookup: Result<Option<(u64, u64)>, u8>) -> u32 {
    let number = match lookup {
        Ok(Some((id, side))) => 100_000_000u128 + 10 * u128::from(id) + u128::from(side),
        _ if pair < 100_000 => u128::from(pair) + 10_000,
        _ if pair >= 100_000_000 => u128::from(pair),
        _ => return u32::MAX,
    };
    u32::try_from(number).unwrap_or(u32::MAX)
}

fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let &[pair, len, token, n, key, id, m, row, a, b] = v.as_slice() else {
            panic!()
        };
        if pair >= len {
            println!("bounds");
            continue;
        }
        let result = reverse(
            token,
            (n == 1).then_some((key, id)),
            (m == 1).then_some((row, [a, b])),
        );
        let status = match result {
            Ok(Some((x, s))) => format!("{s}/{x}"),
            Ok(None) => "2/-".into(),
            Err(e) => format!("3/{e}"),
        };
        println!("{status} c8/{:08x}", wire(pair, result));
    }
}
