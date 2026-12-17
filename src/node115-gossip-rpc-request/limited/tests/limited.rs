use node115_gossip_rpc_request_limited::{Error, ReadError, Request, decode_from_slice};

#[test]
fn physical_count_and_logical_limit_are_independent() {
    let mut wire = vec![252, 0, 0, 0, 0, 253];
    wire.extend_from_slice(&u64::MAX.to_le_bytes());
    wire.push(253);
    wire.extend_from_slice(&7u64.to_le_bytes());
    wire.push(255);
    let request = Request::Variant0 {
        first: u64::MAX,
        second: 7,
    };
    assert_eq!(decode_from_slice(&wire, 20), Ok((request, 23)));
    assert_eq!(
        decode_from_slice(&wire, 19),
        Err(Error::Read(ReadError::Limit))
    );
    // Remove the suffix and the last payload byte. Precharge wins at 19.
    wire.truncate(22);
    assert_eq!(
        decode_from_slice(&wire, 19),
        Err(Error::Read(ReadError::Limit))
    );
    assert_eq!(
        decode_from_slice(&wire, 20),
        Err(Error::Read(ReadError::UnexpectedEnd { additional: 1 }))
    );
}

#[test]
fn fresh_limited_rows_from_frozen_request_relation() {
    let mut counts = [0; 2];
    for line in include_str!("../../cases.tsv").lines() {
        let fields: Vec<_> = line.split('\t').collect();
        if fields[..2] != ["1", "0"] {
            continue;
        }
        let input: Vec<_> = (0..fields[3].len() / 2)
            .map(|i| u8::from_str_radix(&fields[3][2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let mut expected = fields[4].split('|');
        let label = expected.next().unwrap();
        let consumed = expected.next().unwrap().parse::<usize>().unwrap();
        let result = decode_from_slice(&input, fields[2].parse().unwrap());
        counts[result.is_ok() as usize] += 1;
        let actual = match result {
            Ok((request, n)) => {
                assert_eq!(n, consumed, "{line}");
                match request {
                    Request::Variant0 { first, second } => format!("v0:{first}:{second}"),
                    Request::Variant1 => "v1".into(),
                    Request::Variant2 => "v2".into(),
                }
            }
            Err(Error::Read(ReadError::Limit)) => "e2".into(),
            Err(Error::Read(ReadError::UnexpectedEnd { additional })) => format!("e0:{additional}"),
            Err(Error::Read(ReadError::Invalid {
                expected_raw,
                found_raw,
            })) => format!("e3:{expected_raw}:{found_raw}"),
            Err(Error::InvalidVariant { index }) => format!("e5:{index}"),
        };
        assert_eq!(actual, label, "{line}");
    }
    assert_eq!(counts, [150, 40]);
}
