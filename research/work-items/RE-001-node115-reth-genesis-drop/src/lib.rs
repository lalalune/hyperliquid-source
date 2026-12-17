use std::collections::BTreeMap;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use bytes::Bytes as Buffer;
type JsonFields = BTreeMap<String, serde_json::Value>;
type ConfigFields = BTreeMap<String, [u128; 4]>;
struct Account {
    nonce: Option<u64>,
    balance: [u64; 4],
    code: Option<Buffer>,
    storage: Option<BTreeMap<[u8; 32], [u8; 32]>>,
    words: [u64; 5],
}
type Accounts = BTreeMap<[u8; 20], Account>;
#[repr(C)]
struct Config {
    head: [u64; 74],
    json: JsonFields,
    fields: ConfigFields,
    pad: [u64; 6],
}
#[repr(C)]
struct Prefix {
    fee: Option<u128>,
    words: [u128; 3],
}
pub struct Genesis {
    cfg: Config,
    fee: Prefix,
    extra: Buffer,
    alloc: Accounts,
    tail: [u64; 9],
}
#[no_mangle]
pub static DROP_GENESIS: unsafe fn(*mut Genesis) = std::ptr::drop_in_place;
#[no_mangle]
pub static DROP_STORAGE: unsafe fn(*mut BTreeMap<[u8; 32], [u8; 32]>) = std::ptr::drop_in_place;

// The names and unused payloads are layout hypotheses. These offsets connect
// the drop order to the builder, config maps and account iterator.
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Option<Genesis>>() == 0x380);
    assert!(offset_of!(Genesis, fee) == 0);
    assert!(offset_of!(Genesis, extra) == 0x50);
    assert!(offset_of!(Genesis, cfg.json) == 0x2c0);
    assert!(offset_of!(Genesis, cfg.fields) == 0x2d8);
    assert!(offset_of!(Genesis, alloc) == 0x320);
    assert!(size_of::<Account>() == 152);
    assert!(offset_of!(Account, code) == 80);
    assert!(offset_of!(Account, storage) == 16);
};
