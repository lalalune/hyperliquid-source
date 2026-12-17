use bincode_fork::{
    DecoderImpl, SliceReader,
    de::{ClientBlocksErrorWire as Server, GossipResponseWire as G},
    standard,
};
use node115_gossip_response_composed::{
    ComposedResponse as C, Response as P, decode_prefix_with_success,
};
fn main() {
    let mut counts = [0usize; 5];
    let mut rows = vec![251, 0, 0, 0, 1];
    rows.extend([0; 73]);
    let mut frames = vec![
        rows,
        vec![0, 0, 0],
        vec![2, 0],
        vec![1, 0],
        vec![1, 253, 255, 255, 255, 255, 255, 255, 255, 255],
    ];
    for i in 0..=255 {
        frames.extend([
            vec![i, 1, 1, 2, 3, 4, 1, 6, 99],
            vec![0, 1, i, 251, 1, 2, 3, 99],
            vec![1, 1, i, 1, 2, 3, 4, 0, 5],
            vec![1, 1, 0, 1, 2, 3, 4, i, 7],
            vec![
                252, 1, 0, 0, 0, 2, 0, 1, 2, 3, 4, 1, i, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
            ],
            vec![2, i, 1, 2, 3, 4, 0],
            vec![2, 1, 1, 2, 3, 4, i, 7],
            vec![2, 1, i, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 1, 4, 99],
        ]);
    }
    for v in frames {
        for cut in 0..=v.len() {
            for limit in (1..=80).chain([223, 224, 225, u64::MAX]) {
                let data = &v[..cut];
                let initial = 10;
                let parent = decode_prefix_with_success(data, Some(limit), initial);
                let mut d = DecoderImpl::with_initial_bytes_read(
                    SliceReader::new(data),
                    standard().with_limit_bytes(limit),
                    initial,
                );
                let child = G::decode_with_calendar(&mut d, |_| 1);
                assert_eq!(d.bytes_read(), parent.charged, "{data:?} {limit}");
                assert_eq!(d.reader().remaining(), parent.remaining, "{data:?} {limit}");
                let route = match (child, parent.result) {
                    (Err(_), Err(_)) => 0,
                    (Ok(G::ClientBlocks(Ok(rows))), Ok(C::ClientBlocksSuccess(other))) => {
                        assert_eq!(rows.len(), other.len());
                        1
                    }
                    (Ok(G::ClientBlocks(Err(e))), Ok(C::Parent(P::ClientBlocksError(other)))) => {
                        let pair = match e {
                            Server::Unit(i) => (i, None),
                            Server::Pair { index, fields } => (index, Some(fields)),
                        };
                        assert_eq!(pair, (other.index, other.fields));
                        2
                    }
                    (Ok(G::Addresses(a)), Ok(C::Parent(P::Addresses(b)))) => {
                        assert_eq!(a.len(), b.len());
                        for (x, y) in a.iter().zip(b) {
                            assert_eq!((x.fixed, x.flag, x.value), (y.fixed, y.flag, y.value));
                        }
                        3
                    }
                    (Ok(G::Status(a)), Ok(C::Parent(P::Variant2(b)))) => {
                        assert_eq!(
                            a.map(|x| (x.fields, x.round)),
                            b.map(|y| (y.fields, y.optional_value))
                        );
                        4
                    }
                    x => panic!("{data:?} {limit} {x:?}"),
                };
                counts[route] += 1;
            }
        }
    }
    assert!(counts.iter().all(|&n| n > 0));
    println!(
        "failures, client successes, server errors, addresses, status {counts:?} total {}",
        counts.iter().sum::<usize>()
    );
}
