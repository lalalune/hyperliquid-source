use bincode_fork::{
    Decode, DecoderImpl, SliceReader,
    de::{ClientBlocksErrorWire, GossipResponseWire},
    standard,
};

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (limit, wire) = line.split_once(' ').unwrap();
        let bytes: Vec<_> = (0..wire.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&wire[i..i + 2], 16).unwrap())
            .collect();
        let config = if limit == "-" {
            standard()
        } else {
            standard().with_limit_bytes(limit.parse().unwrap())
        };
        let mut d = DecoderImpl::new(SliceReader::new(&bytes), config);
        let GossipResponseWire::ClientBlocks(Err(value)) = GossipResponseWire::decode(&mut d).unwrap()
        else {
            panic!("wrong response");
        };
        print!("{} {} ", d.reader().remaining().len(), d.bytes_read());
        match value {
            ClientBlocksErrorWire::Unit(index) => println!("{index}"),
            ClientBlocksErrorWire::Pair { index, fields: [a, b] } => println!("{index} {a} {b}"),
        }
    }
}
