use node115_gossip_address_vector::{decode_prefix, Error, ReadError, Record};
// 0x58251a0 vector and 0x5aaa460 element. Input starts after the outer tag.
#[test]
fn vector_prepayment_precedes_refund_and_element_reads() {
    let mut bytes = [1, 0, 1, 2, 3, 4, 1, 251, 0x34, 0x12, 77];
    let limited = decode_prefix(&bytes, Some(31), 0);
    assert_eq!(limited.result, Err(Error::Read(ReadError::Limit)));
    assert_eq!((limited.charged, limited.remaining), (32, &bytes[1..]));
    let ok = decode_prefix(&bytes, Some(32), 0);
    assert_eq!(
        ok.result,
        Ok(vec![Record {
            fixed: 0x04030201,
            flag: true,
            value: 0x1234
        }])
    );
    assert_eq!((ok.charged, ok.remaining), (21, &bytes[10..]));
    bytes[6] = 2;
    let bad = decode_prefix(&bytes, Some(32), 0);
    assert_eq!(bad.result, Err(Error::InvalidBool));
    assert_eq!((bad.charged, bad.remaining), (13, &bytes[7..]));
}
