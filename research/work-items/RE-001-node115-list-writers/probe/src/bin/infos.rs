//! Compact JSON writers of lists of identifiers, addresses and decimal amounts.
use list_writers::{Address, Amount, Digest, L1Map, Shown};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    hint::black_box,
};

/// Index of a token or an asset.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Token(usize);

/// Name of a coin.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Coin(String);

#[derive(Serialize)]
struct Pair {
    borrow: Amount,
    supply: Amount,
    total: u64,
    limit: Option<u64>,
    last: u64,
}

#[derive(Serialize)]
struct Limits {
    asset: u64,
    by_name: L1Map<Coin, Amount>,
    by_asset: L1Map<Token, Amount>,
    pairs: L1Map<Token, Pair>,
}

#[derive(Serialize)]
struct Lists {
    asset: u64,
    amounts: Vec<(Token, Amount)>,
    users: Vec<(Address, Amount)>,
    named: BTreeSet<Token>,
    hash: Digest,
}

#[derive(Serialize)]
struct Other {
    named: BTreeSet<Token>,
    last: Vec<(Token, Amount)>,
    first: Vec<(Address, Amount)>,
    amount: Amount,
    pair: Pair,
    shown: Shown,
    index: usize,
    keyed: BTreeMap<u64, Amount>,
}

#[derive(Serialize)]
struct Quote {
    bid: Amount,
    ask: Amount,
    mid: Option<Amount>,
    size: Amount,
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod numbers {
    use serde::Serialize;
    use std::{collections::BTreeMap, hint::black_box};

    #[derive(Serialize)]
    struct Counters {
        height: u64,
        round: u64,
        seen: Vec<u64>,
        votes: BTreeMap<u64, u64>,
    }

    pub fn keep() {
        black_box((|x| serde_json::to_vec(x)) as super::Writer<Counters>);
        black_box((|x| serde_json::to_vec(x)) as super::Writer<Vec<Counters>>);
    }
}

#[derive(Serialize)]
struct Balance {
    token: Option<Token>,
    decimals: u32,
    range: (Token, Token),
    quotes: (Amount, Amount),
    spread: [Amount; 2],
    level: u8,
}

#[derive(Serialize)]
struct Asset {
    index: Token,
    parent: Option<Token>,
    decimals: u32,
    range: (Token, Token),
    quotes: (Amount, Amount),
    spread: [Amount; 2],
    level: u8,
}

type Writer<T> = fn(&T) -> serde_json::Result<Vec<u8>>;

fn main() {
    numbers::keep();
    black_box((|x| serde_json::to_vec(x)) as Writer<Limits>);
    black_box((|x| serde_json::to_vec(x)) as Writer<Lists>);
    black_box((|x| serde_json::to_vec(x)) as Writer<Other>);
    black_box((|x| serde_json::to_vec(x)) as Writer<Vec<Pair>>);
    black_box((|x| serde_json::to_vec(x)) as Writer<Vec<Token>>);
    black_box((|x| serde_json::to_vec(x)) as Writer<u64>);
    black_box((|x| serde_json::to_vec(x)) as Writer<Quote>);
    black_box((|x| serde_json::to_vec(x)) as Writer<Balance>);
    black_box((|x| serde_json::to_vec(x)) as Writer<Asset>);
    black_box((|x| serde_json::to_vec(x)) as Writer<Vec<Asset>>);
    black_box((|x| serde_json::to_vec(x)) as Writer<Vec<Quote>>);
    black_box((|x| serde_json::to_vec(x)) as Writer<Vec<Amount>>);
}
