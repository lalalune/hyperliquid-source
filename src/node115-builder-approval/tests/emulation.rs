//! RE-004 #3913: the Rust approval state against node #115 `approve_builder_fee` (0x3c1a510) as
//! interpreted by `research/work-items/RE-004-node115-approve-builder-fee-emulation-115/verify.py`.
//!
//! `cases.tsv` lists, per case, the approvals the user holds, the builder key and raw fee word of the
//! request, and the status word and approvals the target leaves when interpreted from entry to return
//! (the user is always the key 0x77 x 20). The Rust state must agree on every case, including the raw
//! fee words 0x8000000000000000 (-0.0) and NaN bits, which the target treats as nonzero fees.

use node115_builder_approval::*;

const CASES: &str = include_str!(
    "../../../research/work-items/RE-004-node115-approve-builder-fee-emulation-115/cases.tsv"
);

fn key(hex: &str) -> Address {
    let mut out = [0u8; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn rows(text: &str) -> Approvals {
    if text == "none" {
        return Approvals::new();
    }
    text.split(';')
        .map(|row| {
            let (k, fee) = row.split_once(':').unwrap();
            (key(k), u64::from_str_radix(fee, 16).unwrap())
        })
        .collect()
}

#[test]
fn approval_state_matches_the_interpreted_writer() {
    let user = [0x77u8; 20];
    let (mut cases, mut refused) = (0, 0);
    for line in CASES.lines().filter(|line| !line.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        let label = f[1];
        let mut users = Users::new();
        if f[2] != "-" {
            users.insert(user, rows(f[3]));
        }
        let status = approve(
            &mut users,
            user,
            key(f[4]),
            u64::from_str_radix(f[5], 16).unwrap(),
        );
        assert_eq!(status as u16, u16::from_str_radix(f[6], 16).unwrap(), "{label}");
        assert_eq!(users[&user], rows(f[7]), "{label}");
        assert_eq!(users.len(), 1, "{label}");
        refused += (status == Status::TooMany) as usize;
        cases += 1;
    }
    assert_eq!((cases, refused), (125, 17));
}
