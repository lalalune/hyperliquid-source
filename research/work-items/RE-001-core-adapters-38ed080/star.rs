#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
use l1_map::L1Map;
type User = [u8; 20];
struct Builder {
    user: User,
    fee: u64,
    splits: Vec<[u64; 4]>,
}
pub struct OrderAction {
    orders: Vec<[u64; 7]>,
    grouping: u64,
    builder: Option<Builder>,
}
pub enum Proxy {
    ModifyApproval(bool),
    ModifyBackstopLiquidatorApproval(bool),
    SetReduceOnly(bool),
    Cancel(Vec<(u32, u64)>),
    CancelAll(Option<Vec<u32>>),
    Order(OrderAction),
    SendAsset(User, String),
}
pub enum Star {
    Proxy(User, Proxy),
    SetOracle(L1Map<String, String>),
}
#[unsafe(no_mangle)]
pub static DROP: unsafe fn(*mut Star) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
pub static MAP: unsafe fn(*mut L1Map<String, String>) = std::ptr::drop_in_place;
const _: () = assert!(size_of::<Star>() == 112);
