use bincode_fork::{de::GossipRpcRequest as Q, *};
use node115_gossip_rpc_request::{Error, ReadError, Request, decode_prefix};
fn main() {
    let mut count = 0;
    for prefix in [&[][..], &[0], &[0, 42]] {
        for marker in 0..=255 {
            for tail in 0..=9 {
                let mut bytes = prefix.to_vec();
                bytes.push(marker);
                bytes.extend((0..tail).map(|n| 17 * n));
                for limit in [
                    None,
                    Some(3),
                    Some(4),
                    Some(11),
                    Some(12),
                    Some(19),
                    Some(20),
                ] {
                    let cfg = limit.map_or(standard(), |n| standard().with_limit_bytes(n));
                    let mut d = DecoderImpl::new(SliceReader::new(&bytes), cfg);
                    let actual = Q::decode(&mut d);
                    let o = decode_prefix(&bytes, limit, 0);
                    let want = match o.result {
                        Ok(Request::Variant0 { first, second }) => {
                            Ok(Q::ClientBlocks { first, second })
                        }
                        Ok(Request::Variant1) => Ok(Q::Peers),
                        Ok(Request::Variant2) => Ok(Q::Status),
                        Err(Error::InvalidVariant { index }) => {
                            Err(DecodeError::UnexpectedVariant {
                                type_name: "GossipRpcRequest",
                                allowed: &AllowedEnumVariants::Range { min: 0, max: 2 },
                                found: index,
                            })
                        }
                        Err(Error::Read(ReadError::Limit)) => Err(DecodeError::LimitExceeded),
                        Err(Error::Read(ReadError::UnexpectedEnd { additional })) => {
                            Err(DecodeError::UnexpectedEnd {
                                additional: additional as usize,
                            })
                        }
                        Err(Error::Read(ReadError::Invalid {
                            expected_raw,
                            found_raw,
                        })) => Err(DecodeError::InvalidIntegerType {
                            expected: IntegerType::from_raw(expected_raw).unwrap(),
                            found: IntegerType::from_raw(found_raw).unwrap(),
                        }),
                    };
                    assert_eq!(
                        (actual, d.reader().remaining(), d.bytes_read()),
                        (want, o.remaining, o.charged),
                        "{bytes:?} {limit:?}"
                    );
                    count += 1;
                }
            }
        }
    }
    println!("request differential passed {count}");
}
