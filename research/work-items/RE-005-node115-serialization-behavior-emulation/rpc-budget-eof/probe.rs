use bincode_fork::{
    Decode, DecodeError, DecoderImpl, SliceReader,
    de::{GossipResponseWire, GossipRpcRequest},
    standard,
};

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut args = line.split_ascii_whitespace();
        let request = args.next() == Some("0");
        let limit = args.next().unwrap().parse().unwrap();
        let prior = args.next().unwrap().parse().unwrap();
        let wire = args.next().unwrap_or("");
        let bytes: Vec<_> = (0..wire.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&wire[i..i + 2], 16).unwrap())
            .collect();
        let mut d = DecoderImpl::new(SliceReader::new(&bytes), standard().with_limit_bytes(limit));
        d.claim_bytes_read(prior).unwrap();
        let err = if request {
            GossipRpcRequest::decode(&mut d).unwrap_err()
        } else {
            GossipResponseWire::decode(&mut d).unwrap_err()
        };
        let additional = match err {
            DecodeError::UnexpectedEnd { additional } => additional,
            DecodeError::LimitExceeded => 0,
            _ => panic!("{err:?}"),
        };
        println!(
            "{} {} {} {}",
            d.reader().remaining().len(),
            d.bytes_read(),
            err.tag(),
            additional
        );
    }
}
