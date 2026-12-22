// SPDX-License-Identifier: MIT
//! Place only resolved PC-relative fields of a previously compiled body.
#![forbid(unsafe_code)]
use std::io::{self, Read, Write};

fn link(mut obj: Vec<u8>, start: u64, fields: &[(usize, u64)]) -> Result<Vec<u8>, &'static str> {
    let mut end = 0;
    for &(at, target) in fields {
        if at < end {
            return Err("overlapping or unordered relocation");
        }
        end = at.checked_add(4).ok_or("offset overflow")?;
        let after = start.checked_add(end as u64).ok_or("address overflow")?;
        let delta = i32::try_from(i128::from(target) - i128::from(after))
            .map_err(|_| "relative address out of range")?;
        obj.get_mut(at..end)
            .ok_or("truncated operand")?
            .copy_from_slice(&delta.to_le_bytes());
    }
    Ok(obj)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let start = args.next().unwrap().parse().unwrap();
    let fields: Vec<_> = args
        .map(|arg| {
            let (at, target) = arg.split_once('=').unwrap();
            (at.parse().unwrap(), target.parse().unwrap())
        })
        .collect();
    let mut obj = Vec::new();
    io::stdin().read_to_end(&mut obj).unwrap();
    io::stdout()
        .write_all(&link(obj, start, &fields).unwrap())
        .unwrap();
}

#[test]
fn checked_relative_fields() {
    let base = 1_u64 << 33;
    for value in [i32::MIN, -1, 0, 1, i32::MAX] {
        let dst = (base + 5).checked_add_signed(value.into()).unwrap();
        let linked = link(vec![0x90; 6], base, &[(1, dst)]).unwrap();
        assert_eq!(&linked[1..5], &value.to_le_bytes());
        assert_eq!((linked[0], linked[5]), (0x90, 0x90));
    }
    assert!(link(vec![0; 4], base, &[(0, base + 4 + (1 << 31))]).is_err());
    assert!(link(vec![0; 4], base, &[(0, base + 3 - (1 << 31))]).is_err());
    assert!(link(vec![0; 8], base, &[(1, base), (4, base)]).is_err());
    assert!(link(vec![0; 3], base, &[(0, base)]).is_err());
    assert!(link(vec![0; 8], u64::MAX, &[(1, base)]).is_err());
    assert!(link(vec![], 0, &[(usize::MAX, 0)]).is_err());
}
