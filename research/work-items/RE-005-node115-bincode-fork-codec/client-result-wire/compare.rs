use bincode_fork::{
    DecoderImpl, SliceReader,
    de::{ClientBlocksErrorWire as Server, ClientWire},
    standard,
};
use node115_gossip_response_composed::{
    ComposedResponse as C, Response as P, decode_prefix_with_success,
};
fn main() {
    let mut counts = [0usize; 3];
    let mut frames = vec![vec![0, 0, 0], vec![0, 0, 1], vec![0, 251, 2, 0]];
    frames[1].extend([0; 73]);
    for tag in 0..=255 {
        for marker in [0, 250, 251, 252, 253, 254, 255] {
            let mut v = vec![0, 251, 1, 0, tag, marker];
            v.extend(1..=9);
            v.extend([marker, 88]);
            frames.push(v);
        }
    }
    for v in frames {
        for cut in 1..=v.len() {
            for limit in (4..=36).chain([213, 214, 215, u64::MAX]) {
                let data = &v[..cut];
                let parent = decode_prefix_with_success(data, Some(limit), 0);
                let mut d = DecoderImpl::with_initial_bytes_read(
                    SliceReader::new(&data[1..]),
                    standard().with_limit_bytes(limit),
                    4,
                );
                let child = ClientWire::decode_result_with_calendar(&mut d, |_| 1);
                assert_eq!(d.bytes_read(), parent.charged);
                assert_eq!(d.reader().remaining(), parent.remaining);
                match (child, parent.result) {
                    (Err(_), Err(_)) => counts[0] += 1,
                    (Ok(Ok(rows)), Ok(C::ClientBlocksSuccess(other))) => {
                        assert_eq!(rows.len(), other.len());
                        counts[1] += 1
                    }
                    (Ok(Err(e)), Ok(C::Parent(P::ClientBlocksError(other)))) => {
                        let pair = match e {
                            Server::Unit(i) => (i, None),
                            Server::Pair { index, fields } => (index, Some(fields)),
                        };
                        assert_eq!(pair, (other.index, other.fields));
                        counts[2] += 1
                    }
                    x => panic!("{data:?} {limit} {x:?}"),
                }
            }
        }
    }
    println!("decode failures, client successes, server errors {counts:?}");
}
