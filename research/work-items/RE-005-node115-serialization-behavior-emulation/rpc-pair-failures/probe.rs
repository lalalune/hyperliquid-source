use bincode_fork::{
    Decode, DecodeError, DecoderImpl, SliceReader, de::GossipResponseWire, standard,
};
use node115_client_blocks_error::{Error, ReadError, decode_prefix};

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut args = line.split_ascii_whitespace();
        let limit = args.next().unwrap().parse().unwrap();
        let prior = args.next().unwrap().parse().unwrap();
        let wire = args.next().unwrap();
        let bytes: Vec<_> = (0..wire.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&wire[i..i + 2], 16).unwrap())
            .collect();
        let mut d = DecoderImpl::new(SliceReader::new(&bytes), standard().with_limit_bytes(limit));
        d.claim_bytes_read(prior).unwrap();
        let err = GossipResponseWire::decode(&mut d).unwrap_err();
        let detail = match err {
            DecodeError::UnexpectedEnd { additional } => ReadError::UnexpectedEnd {
                additional: additional as u64,
            },
            DecodeError::LimitExceeded => ReadError::Limit,
            DecodeError::InvalidIntegerType { expected, found } => ReadError::Invalid {
                expected_raw: expected as u8,
                found_raw: found as u8,
            },
            _ => panic!("{err:?}"),
        };
        assert_eq!(&bytes[..2], &[0, 1]);
        let child = decode_prefix(&bytes[2..], Some(limit), prior as u64 + 8);
        assert_eq!(child.result, Err(Error::Read(detail)));
        assert_eq!(child.remaining, d.reader().remaining());
        assert_eq!(child.charged, d.bytes_read());
        print!("{} {} {}", child.remaining.len(), child.charged, err.tag());
        match detail {
            ReadError::Limit => println!(),
            ReadError::UnexpectedEnd { additional } => println!(" {additional}"),
            ReadError::Invalid {
                expected_raw,
                found_raw,
            } => println!(" {expected_raw} {found_raw}"),
        }
    }
}
