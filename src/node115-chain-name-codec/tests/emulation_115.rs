use node115_chain_name_codec::{ChainName, UnknownVariantError};

fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn matches_all_emulated_node115_chain_visit_str_vectors() {
    let tsv = include_str!(
        "../../../research/work-items/RE-015-node115-constants-behavior-emulation/vectors.tsv"
    );
    let mut checked = 0usize;
    for line in tsv.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols[0] != "chain_visit_str" {
            continue;
        }
        let raw = decode_hex(cols[1]);
        let input = std::str::from_utf8(&raw).unwrap();
        let res = ChainName::visit_str_result(input);
        match cols[2] {
            "ok" => {
                let tag: u8 = cols[3].parse().unwrap();
                let got = res.expect("expected Ok");
                assert_eq!(got as u8, tag);
                // Verify two-step fixstr encoding
                let mut buf = Vec::new();
                got.encode_fixstr_into(&mut buf);
                assert_eq!(buf[0], 0xa0 | (input.len() as u8));
                assert_eq!(&buf[1..], input.as_bytes());
            }
            "err" => {
                let err = res.expect_err("expected Err");
                assert_eq!(err, UnknownVariantError::new(input));
                assert_eq!(
                    err.to_string(),
                    format!(
                        "unknown variant `{}`, expected one of `Local`, `Sandbox`, `Testnet`, `Mainnet`",
                        input.escape_debug()
                    )
                );
                assert_eq!(UnknownVariantError::expected(), cols[4].split(',').collect::<Vec<_>>().as_slice());
            }
            other => panic!("unexpected status {other}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 12);
}
