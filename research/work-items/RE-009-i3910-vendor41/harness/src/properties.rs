use std::collections::BTreeMap;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Shard {
    Exchange,
    Rpc,
    EvmState,
}

type Table<'a> = BTreeMap<&'a str, Option<String>>;

#[inline(never)]
pub fn collect<'a>(input: Vec<(Shard, Table<'a>)>) -> BTreeMap<Shard, Table<'a>> {
    input.into_iter().collect()
}

#[inline(never)]
pub fn sort(rows: &mut [(Shard, Table<'_>)]) {
    rows.sort_by(|a,b| a.0.cmp(&b.0));
}

#[inline(never)]
pub fn encode(row: &[(u8, u16, u32, u64, i16, i32, i64)]) -> Vec<u8> {
    rmp_serde::to_vec_named(&row).unwrap()
}

#[inline(never)]
pub fn encode_plain(row: &[(u8, u16, u32, u64, i16, i32, i64)]) -> Vec<u8> {
    rmp_serde::to_vec(&row).unwrap()
}

#[inline(never)]
pub fn encode_vecs(row: &[Vec<u64>]) -> Vec<u8> {
    rmp_serde::to_vec(&row).unwrap()
}

pub fn retain() {
    use std::hint::black_box;
    black_box([Shard::Exchange, Shard::Rpc, Shard::EvmState]);
    black_box(collect as *const ());
    black_box(sort as *const ());
    black_box(encode as *const ());
    black_box(encode_plain as *const ());
    black_box(encode_vecs as *const ());
}
