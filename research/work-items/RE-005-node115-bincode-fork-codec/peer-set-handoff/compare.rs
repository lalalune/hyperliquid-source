use bincode_fork::{
    DecoderImpl, SliceReader,
    de::GossipResponse,
    peers::{Peer, PeerSet},
    standard,
};
use node115_peers_response_set::{Storage, decode_payload};
fn main() {
    let mut counts = [0; 3];
    for line in include_str!("../../../../src/node115-peers-response-set/tests/corpus.tsv")
        .lines()
        .skip(1)
    {
        let mut fields = line.split('\t');
        let id = fields.next().unwrap();
        let hex = fields.next().unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        if bytes.len() < 5 || bytes[4] == 1 {
            continue;
        }
        let n = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        if n > 10000 || bytes.len() < 5 + n {
            continue;
        }
        let data = &bytes[5..5 + n];
        if data.first() != Some(&1) {
            continue;
        }
        let mut d = DecoderImpl::new(SliceReader::new(data), standard().with_limit_bytes(10000));
        let actual = GossipResponse::decode_with_calendar(&mut d, |_| unreachable!());
        let Ok((set, _, cost, rest)) = decode_payload(data) else {
            assert!(actual.is_err(), "{id}");
            counts[2] += 1;
            continue;
        };
        assert_eq!(
            (d.bytes_read(), d.reader().remaining().len()),
            (cost, rest),
            "{id}"
        );
        let (storage, rows): (_, Vec<_>) = match actual.unwrap() {
            GossipResponse::Addresses(PeerSet::Small(q)) => (Storage::Small, q.into()),
            GossipResponse::Addresses(PeerSet::Tree(t)) => (
                Storage::Tree,
                t.into_iter()
                    .map(|(key, (value, flag))| Peer { key, value, flag })
                    .collect(),
            ),
            _ => panic!("{id}"),
        };
        counts[usize::from(storage == Storage::Tree)] += 1;
        assert_eq!(storage, set.storage(), "{id}");
        assert_eq!(rows.len(), set.len(), "{id}");
        for (r, p) in rows.iter().zip(set.peers()) {
            assert_eq!((r.key, r.value, r.flag), (p.key, p.value, p.flag), "{id}");
        }
    }
    assert!(counts.iter().all(|&n| n > 0));
    println!("RE-012 plain tag-one payloads [small, tree, rejected] {counts:?}");
}
