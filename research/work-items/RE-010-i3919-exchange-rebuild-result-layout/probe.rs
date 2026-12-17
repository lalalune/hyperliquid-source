extern crate funding_result_layout;
use funding_result_layout::{Settlement,AccountSettlementView};
#[no_mangle]
pub fn funding_result_view<'a>(value: &'a Settlement, user: &[u8;20]) -> AccountSettlementView<'a> {
    value.native_account_view(*user)
}
