use event_id::*;
use serde::Serialize;
fn main() {
    let id = std::hint::black_box(EthEventId {
        b: 0,
        t: 0,
        e: Event::Deposit,
        i: 0,
        h: Hash([0; 32]),
    });
    let ids = vec![id];
    std::hint::black_box(rmp_serde::to_vec_named(&ids).unwrap());
    std::hint::black_box(rmp_serde::to_vec(&ids).unwrap());
    let mut serializer = rmp_serde::Serializer::new(Vec::new());
    ids.serialize(std::hint::black_box(&mut serializer))
        .unwrap();
    write_hex(&mut [0; 42], &[0; 20], &mut serializer).unwrap();
    std::hint::black_box(serializer.into_inner());
}
