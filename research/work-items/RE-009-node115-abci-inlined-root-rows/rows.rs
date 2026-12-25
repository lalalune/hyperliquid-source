//! RE-009. Coercions of six typed rows to dyn Visit. Rows use the Rust default
//! layout and field declarations in projection order.
#![cfg_attr(owned, allow(dead_code))]
mod alloc;
mod types;
use root::{Error, Node, Status, Visit};
use std::collections::BTreeSet;
use types::*;

// The child operations are a separate boundary. ID distinguishes
// visit/constructor pairs even when their receivers have the same layout.
#[repr(transparent)]
#[derive(Default)]
struct Field<T, const ID: usize>(T);

#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn apply(id: usize, item: *const (), out: &mut Node) -> Status;
    safe fn init(id: usize, item: *const ()) -> Node;
}

impl<T, const ID: usize> Visit for Field<T, ID> {
    fn visit(&self, out: &mut Node) -> Status {
        apply(ID, (&raw const self.0).cast(), out)
    }
    fn children(&self) -> Node {
        init(ID, (&raw const self.0).cast())
    }
}

include!("group.rs");

#[cfg(test)]
mod tests;
#[cfg(test)]
use tests::{apply, init};

macro_rules! row {
    ($t:ident, $erase:ident, $visit:literal, $ctor:literal, {$($field:ident: $ty:ty => $id:literal),+ $(,)?}) => {
        #[derive(Default)]
        pub struct $t { $($field: Field<$ty, $id>),+ }
        #[cfg(not(owned))]
        impl Visit for $t {
            #[unsafe(export_name = $visit)]
            fn visit(&self, out: &mut Node) -> Status {
                group(out, [$(&[&self.$field as &dyn Visit]),+])
            }
            #[unsafe(export_name = $ctor)]
            fn children(&self) -> Node {
                let count = [$(stringify!($field)),+].len();
                let mut slots = Vec::with_capacity(count);
                for _ in 0..count {
                    slots.push(None);
                }
                Node::Children(slots)
            }
        }
        #[cfg(not(owned))]
        #[unsafe(no_mangle)]
        pub fn $erase(row: &$t) -> &dyn Visit { row }
    };
}

row!(TokenInfo, token_info, "visit_3d1d470", "new_token_info", {
    deployer: Option<Address> => 1,
    spec: TokenSpec => 2,
    spots: Vec<Spot> => 3,
    deploy_time: Time => 4,
    deploy_gas_wei: u64 => 5,
    deploy_gas_token: u64 => 6,
    evm_contract: Option<Contract> => 7,
    full_name: Option<String> => 8,
    seeded_usdc: Option<u64> => 9,
    non_circulating_users: BTreeSet<Address> => 10,
    deployer_trading_fee_share: u64 => 11,
    frozen_users: Option<BTreeSet<Address>> => 12,
    annotation: Option<Annotation> => 13,
});

row!(UserState, user_state, "visit_4307310", "new_user_state", {
    ln: u64 => 14,
    r_upper: usize => 15,
    c: i64 => 16,
    p: i64 => 16,
    t: Time => 17,
    no: usize => 15,
    f: bool => 18,
    r: usize => 15,
    a: Abstraction => 19,
    s: Option<bool> => 20,
});

// Field words reflect the byte reader, including the four Vec/String
// buffers and one Bytes owner independently corroborated by the destructor.
row!(Action75, action75, "visit_4426b20", "new_action75", {
    raw: [u64; 4] => 21,
    byte: u8 => 22,
    first: Vec<u8> => 23,
    second: String => 24,
    third: Vec<u8> => 23,
    fourth: Vec<u8> => 23,
    tag: Choice => 25,
    dword: u32 => 26,
    word: u64 => 27,
    data: bytes::Bytes => 28,
    last: u64 => 29,
});

row!(Vault, vault, "visit_44e6290", "new_vault", {
    name: String => 30,
    description: String => 30,
    create_time: Time => 31,
    vault_user: Address => 32,
    leader: Address => 32,
    user_states: Map<Address, Follower> => 33,
    leader_commission: f64 => 34,
    is_closed: bool => 35,
    lockup_duration: f64 => 36,
    allow_deposits: bool => 35,
    relationship: Relationship => 37,
    always_close_on_withdraw: bool => 35,
    status: Choice => 38,
});

row!(BookOrder, book_order, "visit_44eb3e0", "new_book_order", {
    prev_key: Option<u64> => 39,
    next_key: Option<u64> => 39,
    is_position_tpsl: bool => 35,
    resting_size: u64 => 40,
    original_size: u64 => 40,
    priority_rate: Option<u32> => 41,
    user: Address => 32,
    tif: Option<Tif> => 42,
    core: OrderCore => 43,
    oid: u64 => 44,
});

row!(Clearinghouse, clearinghouse, "visit_4504270", "new_clearinghouse", {
    meta: PerpMeta => 45,
    user_states: UserStates => 46,
    oracle: Oracle => 47,
    total_net_deposit: i64 => 48,
    total_non_bridge_deposit: u64 => 49,
    perform_auto_deleveraging: bool => 35,
    adl_shortfall_remaining: u64 => 49,
    bridge2_withdraw_fee: u64 => 50,
    daily_volume: Map<u32, (u64, u64)> => 51,
    halted_assets: BTreeSet<u64> => 52,
    override_distances: Map<u64, f64> => 53,
    max_withdraw_leverage: u8 => 54,
    last_set_global_time: Time => 31,
    lnsgt: Time => 31,
    usdc_ntl_scale: f64 => 55,
    isolated_external: Map<u64, f64> => 53,
    isolated_oracle: Map<u64, f64> => 53,
    moh: MainOrHip3 => 56,
    znfn: u64 => 49,
});

#[cfg(not(any(test, owned)))]
fn main() {
    std::hint::black_box([
        token_info as *const (),
        user_state as *const (),
        action75 as *const (),
        vault as *const (),
        book_order as *const (),
        clearinghouse as *const (),
    ]);
}

// Expose independent owners of the collection iterators. This keeps the
// B-tree traversal out of line as in the observed destructors.
macro_rules! drop_fn {
    ($id:ident,$ty:ty) => {
        #[unsafe(no_mangle)]
        pub(crate) fn $id() -> unsafe fn(*mut $ty) {
            std::ptr::drop_in_place::<$ty>
        }
    };
}
use std::collections::{btree_map::IntoIter, btree_set};
drop_fn!(annotation_drop, Annotation);
drop_fn!(address_iter, btree_set::IntoIter<Address>);
drop_fn!(follower_iter, IntoIter<Address, Follower>);
drop_fn!(volume_iter, IntoIter<u32, (u64, u64)>);
drop_fn!(halted_iter, btree_set::IntoIter<u64>);
drop_fn!(margin_iter, IntoIter<u32, MarginTable>);
drop_fn!(tier_iter, IntoIter<u64, Tier>);

// The companion build isolates ownership of the identical typed row,
// without taking the separate PerpMeta drop address in a child table.
#[cfg(owned)]
drop_fn!(owned_row, Clearinghouse);
#[cfg(owned)]
fn main() {
    std::hint::black_box(owned_row as *const ());
}
