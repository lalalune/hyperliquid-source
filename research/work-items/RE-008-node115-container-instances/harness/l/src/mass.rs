//! Extra container instances of the records of this crate: maps, sequences and pairs read from MessagePack and JSON.
//! Key and value types only fix the row layout and the decoder that a row calls.
use super::*;
use exch::{FastSeqMap, SeqMap};
use std::collections::BTreeSet;
use std::num::NonZeroI64;

fn containers<'a, T: Deserialize<'a>>(b: &'a [u8]) {
    use_it::<T>(b); use_it::<Option<T>>(b); use_it::<Vec<T>>(b); use_it::<VecDeque<T>>(b);
    use_it::<L1Map<User, T>>(b); use_it::<L1Map<Token, T>>(b); use_it::<L1Map<NonZeroI64, T>>(b);
    use_it::<L1Map<votes::MarginTableId, T>>(b); use_it::<L1Map<String, T>>(b); use_it::<L1Map<Validator, T>>(b);
    use_it::<SeqMap<User, T>>(b); use_it::<SeqMap<Token, T>>(b); use_it::<SeqMap<String, T>>(b);
    use_it::<FastSeqMap<Token, T>>(b); use_it::<FastSeqMap<User, T>>(b);
}
macro_rules! instances { ($($name:ident: $t:ty;)*) => {
    $(#[inline(never)] fn $name(b: &[u8]) { containers::<$t>(b) })*
    pub fn run(b: &[u8]) { $($name(b);)* }
} }
instances! {
    reserve: exch::Reserve; bole_user: book::BoleUserState; sub_account: records::SubAccount;
    exchange_counters: exch::ExchangeCounters; abstraction_counters: exch::AbstractionCounters; bucket_limits: exch::BucketLimits;
    invalid_request: family::InvalidRequest; position_map: book::PositionMap; perp_dex: trackers::PerpDex;
    perp_orders: book::BookOrders<book::PerpMarket>; spot_orders: book::BookOrders<book::SpotMarket>;
    perp_level: book::Level<book::PerpMarket>; spot_level: book::Level<book::SpotMarket>;
    perp_state: book::BookUserState<book::PerpMarket>; users: BTreeSet<User>;
}
