//! Raw downloads through 0x5258780, 0x50d9a6a and 0x50da0e0 in #115.
use node_runtime::{Chain, GossipArtifact, NodeError};
use node115_abci::blake3::blake3_hash;

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn envelope_to_verified_signers_matches_node_115() {
    let data = include_str!(
        "../../../research/work-items/RE-012-node115-gossip-artifact-envelope/cases.tsv"
    );
    let mut total = 0;
    let mut accepted = 0;
    let mut rejected_at_parse = 0;
    for (i, line) in data.lines().skip(1).enumerate() {
        let fields: Vec<_> = line.split('\t').collect();
        assert_eq!(fields.len(), 7);
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet]
            [fields[0].parse::<usize>().unwrap()];
        let expected = fields[1].parse().unwrap();
        let raw = unhex(fields[2]);
        let digest = unhex(fields[4]);
        if !digest.is_empty() {
            assert_eq!(blake3_hash(&unhex(fields[3])).as_slice(), digest);
        }
        let mut trace = fields[5].split(',').filter(|s| !s.is_empty());
        let result = GossipArtifact::from_signed_json_with(&raw, chain, expected, |sig, msg| {
            let row = trace
                .next()
                .unwrap_or_else(|| panic!("case {i} unexpected recovery"));
            let (bytes, signer) = row.split_once('=').unwrap();
            assert_eq!(msg.as_slice(), digest, "case {i}");
            assert_eq!(sig.to_bytes().as_slice(), unhex(bytes), "case {i}");
            (signer != "-").then(|| unhex(signer).try_into().unwrap())
        });
        assert!(
            trace.next().is_none(),
            "case {i} missing recovery {result:?}"
        );
        match fields[6] {
            "utf8" => {
                let error = std::str::from_utf8(&raw).unwrap_err();
                assert_eq!(
                    result.unwrap_err(),
                    NodeError::Config(error.to_string()),
                    "case {i}"
                );
            }
            "envelope" => {
                assert!(digest.is_empty());
                let NodeError::Config(message) = result.unwrap_err() else {
                    panic!("case {i}")
                };
                assert!(!message.starts_with("invalid signatures"), "case {i}");
                rejected_at_parse += 1;
            }
            "decode" => assert!(matches!(result, Err(NodeError::Config(_))), "case {i}"),
            s if s.starts_with("invalid ") || s == "duplicate key" => assert_eq!(
                result.unwrap_err(),
                NodeError::Config(s.to_owned()),
                "case {i}"
            ),
            s => {
                let value = result.unwrap_or_else(|e| panic!("case {i} {e:?}"));
                let parts: Vec<_> = s.split('|').collect();
                assert_eq!(value.index, parts[0].parse::<u64>().unwrap());
                assert_eq!(
                    value.fraction.to_bits(),
                    u64::from_str_radix(parts[1], 16).unwrap()
                );
                assert_eq!(
                    value.oqf.map(f64::to_bits),
                    u64::from_str_radix(parts[2], 16).ok()
                );
                let expected = parts[3]
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|row| {
                        let raw = unhex(row);
                        (raw[..20].try_into().unwrap(), raw[20..].try_into().unwrap())
                    })
                    .collect::<std::collections::BTreeMap<[u8; 20], [u8; 20]>>();
                assert_eq!(value.signers, expected, "case {i}");
                accepted += 1;
            }
        }
        total += 1;
    }
    assert_eq!((total, accepted, rejected_at_parse), (566, 65, 364));
}
