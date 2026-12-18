#![forbid(unsafe_code)]
use primitive_types::H160;
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::{collections::BTreeSet, hint::black_box};
mod unk;
#[derive(Default, Serialize)]
pub struct Positions(BTreeSet<H160>);
#[derive(Default)]
#[repr(C)]
pub struct UserStates {
    user_to_state: Vec<(H160, u64)>,
    a: [u64; 6],
    open_order_tracker: String,
    b: [u64; 6],
    asset_to_oi_szi: Vec<u64>,
    c: u64,
    users_with_positions: Positions,
    ar: BTreeSet<H160>,
    check_all_users_for_liquidatables: bool,
}
impl Serialize for UserStates {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut fields = s.serialize_struct("UserStates", 6)?;
        fields.serialize_field("user_to_state", &self.user_to_state)?;
        fields.serialize_field("users_with_positions", &self.users_with_positions)?;
        fields.serialize_field(
            "check_all_users_for_liquidatables",
            &self.check_all_users_for_liquidatables,
        )?;
        fields.serialize_field("asset_to_oi_szi", &self.asset_to_oi_szi)?;
        fields.serialize_field("open_order_tracker", &self.open_order_tracker)?;
        #[cfg(actual)]
        fields.serialize_field("ar", &self.ar)?;
        #[cfg(control)]
        fields.serialize_field("f5", &self.ar)?;
        fields.end()
    }
}
#[derive(Default, Serialize)]
#[repr(C)]
pub struct Risk {
    meta: Vec<String>,
    #[serde(skip)]
    before: [u64; 9],
    user_states: UserStates,
    oracle: u64,
    #[serde(skip)]
    between: [[u64; 27]; 3],
    #[serde(skip)]
    gap: [u64; 26],
    total_net_deposit: i64,
    total_non_bridge_deposit: u64,
    adl_shortfall_remaining: u64,
    bridge2_withdraw_fee: u64,
    halted_assets: BTreeSet<u64>,
}
const _: () = {
    assert!(std::mem::offset_of!(Risk, user_states) == 96);
    assert!(std::mem::offset_of!(UserStates, users_with_positions) == 176);
    assert!(std::mem::offset_of!(UserStates, ar) == 200);
    assert!(std::mem::size_of::<UserStates>() == 232);
    assert!(std::mem::offset_of!(Risk, oracle) == 328);
    assert!(std::mem::offset_of!(Risk, halted_assets) == 1224);
};
pub fn exercise(a: [u64; 7]) {
    let mut x = Risk::default();
    x.user_states.ar.insert(H160::repeat_byte(a[0] as u8));
    let x = black_box(x);
    let _ = black_box(rmp_serde::to_vec(&x));
    let _ = black_box(rmp_serde::to_vec_named(&x));
    let _ = black_box(rmp_serde::to_vec(&unk::UnknownLen(std::slice::from_ref(
        &x,
    ))));
    let _ = black_box(rmp_serde::to_vec_named(&unk::UnknownLen(
        std::slice::from_ref(&x),
    )));
}
