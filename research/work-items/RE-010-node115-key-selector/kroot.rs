//! Offline #115 key-selector instantiation. Keep each opaque call distinct.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod checks;
mod dispatch;
mod key_selector;
include!("vote.rs");

use checks::*;
use dispatch::*;
use key_selector::*;
use std::hint::black_box;
struct Ctx(u64);
#[repr(u16)]
enum Error {
    Other([u128; 6]),
    Last = 0x1a1,
}
type Keys = Result<Selection, Error>;
macro_rules! payloads {
    ($($id:literal $name:ident($ty:ty)),+ $(,)?) => {
        $(
            #[inline(never)]
            fn $name(payload:&$ty, context:&Self) -> Keys {
                black_box(($id,payload,context));
                black_box(Ok(Default::default()))
            }
        )+
    };
}

impl KeySelectors for Ctx {
    type Error = Error;
    #[inline(never)]
    fn orders(arg: (std::slice::Iter<OrderRow>, &Self)) -> Keys {
        let _ = black_box(arg);
        black_box(Ok(Default::default()))
    }
    #[inline(never)]
    fn asset(arg: SingleAsset<Self>) -> Keys {
        black_box(arg);
        black_box(Ok(Default::default()))
    }
    payloads! {
        2 batch_modify(Rows<Modification>),
        3 cancel(Payload),
        4 cancel_by_cloid(Payload),
        7 create_vault(Payload),
        10 liquidate(Payload),
        13 net_child_vault_positions(Payload),
        29 spot_send(Payload),
        32 sub_account_transfer(Payload),
        42 vault_distribute(Payload),
        43 vault_modify([u8; 22]),
        44 vault_transfer(Payload),
        48 withdraw3(Payload),
        51 usd_class_transfer(Payload),
        57 system_spot_send(Payload),
        59 system_usd_class_transfer(Payload),
        62 cdeposit([u64; 5]),
        68 hip3_deploy(Payload),
        69 send_asset(Payload),
        71 system_send_asset(Payload),
        75 send_to_evm_with_data(Payload),
        79 user_outcome(Payload),
        81 agent_send_asset(Payload),
        82 hip3_liquidator_transfer(Payload),
        88 activate_outcome_deployer(Payload),
        90 outcome_deploy(Payload),
        91 cdeposit2(u64),
    }
}

fn main() {
    black_box(Action::<Payload, V>::select_keys::<Ctx> as *const ());
}
