#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

operations! {
    v64: Bytes<20> => Vec<u64>;
    mm: Bytes<20> => L1Map<u64, L1Map<u64, u64>>;
    b1: Bytes<20> => [u8; 1];
    a3: Bytes<20> => AddressChoice;
    u64: Bytes<20> => u64;
    b2: Bytes<20> => [u8; 2];
    b4: Bytes<20> => [u8; 4];
    w23: Bytes<20> => Words<23>;
    t72c: Bytes<20> => Pair<[u64; 8], bool>;
    ma: Bytes<20> => L1Map<Bytes<20>, u64>;
    s3: Bytes<20> => (String, String, String);
    nz24: Bytes<20> => Pair<NonZeroU64, [u64; 2]>;
}
