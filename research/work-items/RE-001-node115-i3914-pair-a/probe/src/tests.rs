use super::*;
use std::io::Write;
use std::process::{Command, Stdio};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn text(s: &str) -> String {
    let bytes = if let Some(spec) = s.strip_prefix("rep:") {
        let (b, n) = spec.split_once('*').unwrap();
        unhex(b).repeat(n.parse().unwrap())
    } else {
        unhex(s.strip_prefix("hex:").unwrap())
    };
    String::from_utf8(bytes).unwrap()
}

#[test]
fn vault_pair_bytes() {
    // The entry clears the option tag before passing the request copy to the writer.
    let corpus = include_str!("../../../RE-005-node115-vault-address-derivation/corpus.tsv");
    let (mut exact, mut hashed, mut fees) = (0, 0, 0);
    for row in corpus.lines().skip(1) {
        let f: Vec<_> = row.split('\t').collect();
        let mut pair = (
            Creator(Bytes20(unhex(f[2]).try_into().unwrap())),
            CreateVault {
                name: text(f[3]),
                description: text(f[4]),
                initial_usd: f[5].parse().unwrap(),
                nonce: f[6].parse().unwrap(),
                max_usdc_fee: None,
            },
        );
        let bytes = rmp_serde::to_vec_named(&pair).unwrap();
        assert_eq!(bytes.len(), f[9].parse::<usize>().unwrap(), "{}", f[0]);
        if f[11] == "-" {
            let mut hash = Command::new("sha256sum")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            hash.stdin.take().unwrap().write_all(&bytes).unwrap();
            let result = hash.wait_with_output().unwrap();
            assert!(result.status.success());
            assert_eq!(&result.stdout[..64], f[10].as_bytes());
            hashed += 1;
        } else {
            assert_eq!(bytes, unhex(f[11]), "{}", f[0]);
            exact += 1;
        }
        assert_ne!(bytes, rmp_serde::to_vec(&pair).unwrap());
        if f[7] != "-" {
            pair.1.max_usdc_fee = Some(f[7].parse().unwrap());
            assert_ne!(bytes, rmp_serde::to_vec_named(&pair).unwrap());
            fees += 1;
        }
    }
    assert_eq!((exact, hashed, fees), (126, 9, 15));
    println!("{exact} byte comparisons, {hashed} SHA-256 comparisons, 135 compact and {fees} fee controls");
}
