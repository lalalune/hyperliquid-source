//! Exact #115 domain preimages and full Keccak replays at 0x169e950.
use action_wire::eip712::{domain_separator, Eip712Domain, DOMAIN_NAME};
use action_wire::keccak256;

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

fn word<const N: usize>(s: &str) -> Option<[u8; N]> {
    (s != "-").then(|| hex(s).try_into().unwrap())
}

fn text(s: &str) -> Option<String> {
    (s != "-").then(|| String::from_utf8(hex(s)).unwrap())
}

#[test]
fn domain_presence_and_separator_match_node115() {
    let vectors =
        include_str!("../../../research/work-items/RE-005-node115-domain-separator/domains.tsv");
    let mut masks = [0u32; 32];
    for line in vectors.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let mask = fields[0].parse::<usize>().unwrap();
        masks[mask] += 1;
        let name = text(fields[1]);
        let version = text(fields[2]);
        let domain = Eip712Domain {
            name: name.as_deref(),
            version: version.as_deref(),
            chain_id_be: word(fields[3]),
            verifying_contract: word(fields[4]),
            salt: word(fields[5]),
        };
        assert_eq!(domain.encode_type(), fields[6]);
        let preimage = hex(fields[7]);
        assert_eq!(preimage.len(), 32 * (1 + mask.count_ones() as usize));
        assert_eq!(keccak256(fields[6].as_bytes()), preimage[..32]);
        let expected = word::<32>(fields[8]).unwrap();
        assert_eq!(keccak256(&preimage), expected);
        assert_eq!(domain.separator(), expected, "mask {mask}, {domain:?}");
        if mask == 15
            && domain.name == Some(DOMAIN_NAME)
            && domain.verifying_contract == Some([0; 20])
        {
            assert_eq!(domain_separator(domain.chain_id_be.unwrap()), expected);
        }
    }
    assert!(masks.iter().all(|&n| n >= 3));
    assert_eq!(masks.iter().sum::<u32>(), 118);
}
