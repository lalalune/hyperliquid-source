#![no_std]
// RE-009 #3923. Valid freeze snapshots only. No node linkage.
const VALUES: [Option<u64>; 6] = [
    None,
    Some(0),
    Some(1),
    Some(1 << 32),
    Some(1 << 63),
    Some(u64::MAX),
];

const fn changed(before: Option<u64>, after: Option<u64>) -> bool {
    match (before, after) {
        (None, None) => false,
        (Some(a), Some(b)) => a != b,
        _ => true,
    }
}

#[no_mangle]
pub static CASES: [[u64; 5]; 36] = {
    let mut rows = [[0; 5]; 36];
    let mut i = 0;
    while i < rows.len() {
        let a = VALUES[i / 6];
        let b = VALUES[i % 6];
        rows[i] = [
            a.is_some() as u64,
            match a {
                Some(x) => x,
                None => 17,
            },
            b.is_some() as u64,
            match b {
                Some(x) => x,
                None => 23,
            },
            changed(a, b) as u64,
        ];
        i += 1;
    }
    rows
};
