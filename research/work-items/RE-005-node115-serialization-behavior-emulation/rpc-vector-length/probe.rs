use bincode_fork::{Decode, DecodeError, DecoderImpl, SliceReader, de::GossipResponseWire, standard};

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
        let result = GossipResponseWire::decode(&mut d);
        print!("{} {} ", d.reader().remaining().len(), d.bytes_read());
        match result {
            Ok(GossipResponseWire::ClientBlocks(Ok(rows))) => println!("ok {}", rows.len()),
            Err(err) => {
                print!("{}", err.tag());
                match err {
                    DecodeError::UnexpectedEnd { additional } => println!(" {additional}"),
                    DecodeError::LimitExceeded => println!(),
                    DecodeError::InvalidIntegerType { expected, found } => {
                        println!(" {} {}", expected as u8, found as u8)
                    }
                    _ => panic!("{err:?}"),
                }
            }
            _ => panic!(),
        }
    }
}
