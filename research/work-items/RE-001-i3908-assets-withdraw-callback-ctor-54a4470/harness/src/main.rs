#![forbid(unsafe_code)]
use core::hint::black_box;
use assets_withdraw_callback_ctor_54a4470::{
    construct_withdraw_callback_record, CallbackPayload32, WithdrawCallbackRecord,
};

fn main() {
    let ctor: fn(CallbackPayload32) -> WithdrawCallbackRecord =
        black_box(construct_withdraw_callback_record);
    let payload = black_box(CallbackPayload32 { words: [1, 2, 3, 4] });
    black_box(ctor(payload));
}
