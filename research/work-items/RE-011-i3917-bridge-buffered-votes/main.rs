use serde::Serialize;
use std::hint::black_box;
use votes::*;

fn encode<T: Serialize>(values: Vec<T>) {
    let mut serializer = rmp_serde::Serializer::new(Vec::new());
    values.serialize(black_box(&mut serializer)).unwrap();
    black_box(serializer.into_inner());
    black_box(rmp_serde::to_vec_named(&values).unwrap());
}

fn main() {
    encode(vec![black_box(DepositVote {
        user: Address([0; 20]),
        usd: 0,
    })]);
    encode(vec![black_box(WithdrawalVote {
        destination: Address([0; 20]),
        usd: 0,
    })]);
}
