use node115_alt_trading_action_deserialize::{
    payloads::{CancelAction, OrderAction},
    types::DecimalString,
    unvalidated::UnvalidatedVec,
    vote_global::{AssetWire, User},
};
use serde::Deserialize;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Hip3StarProxyOperation {
    ModifyApproval(bool),
    ModifyBackstopLiquidatorApproval(bool),
    SetReduceOnly(bool),
    Cancel(CancelAction),
    CancelAll {
        assets: Option<UnvalidatedVec<AssetWire>>,
    },
    Order(OrderAction),
    SendAsset {
        destination: User,
        amount: DecimalString,
    },
}

pub enum Hip3StarOperation {
    Proxy(User, Hip3StarProxyOperation),
    SetOracle {
        oracle_pxs: node115_alt_trading_action_deserialize::unvalidated::UnvalidatedMap<
            node115_alt_trading_action_deserialize::vote_global::PerpCoin,
            DecimalString,
        >,
    },
}

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Hip3StarProxyOperation> as unsafe fn(*mut _));
    std::hint::black_box(std::ptr::drop_in_place::<Hip3StarOperation> as unsafe fn(*mut _));
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_alt_trading_action_deserialize::{
        deploy::Hip3StarProxyOperation as Baseline,
        types::{Cancel, Order, OrderBuilderInfo, SubBuilder},
    };
    use std::mem::{offset_of, size_of};

    #[test]
    fn allocation_strides() {
        assert_eq!(size_of::<Cancel>(), 16);
        assert_eq!(size_of::<AssetWire>(), 4);
        assert_eq!(size_of::<Order>(), 56);
        assert_eq!(offset_of!(OrderAction, orders), 0);
        assert_eq!(offset_of!(OrderAction, builder), 24);
        assert_eq!(offset_of!(OrderBuilderInfo, s), 0);
        assert_eq!(size_of::<SubBuilder>(), 32);
    }

    #[test]
    fn optional_and_empty_lists_are_distinct() {
        for (text, expected) in [
            (r#"{"cancelAll":{}}"#, None),
            (r#"{"cancelAll":{"assets":null}}"#, None),
            (r#"{"cancelAll":{"assets":[]}}"#, Some(0)),
            (r#"{"cancelAll":{"assets":[0,4294967295]}}"#, Some(2)),
        ] {
            let item: Hip3StarProxyOperation = serde_json::from_str(text).unwrap();
            let Hip3StarProxyOperation::CancelAll { assets } = item else {
                panic!()
            };
            assert_eq!(assets.map(|a| a.0 .0.len()), expected);
            assert_eq!(
                serde_json::from_str::<Baseline>(text).is_ok(),
                expected.is_some()
            );
        }
        assert!(serde_json::from_str::<Hip3StarProxyOperation>(
            r#"{"cancelAll":{"assets":[4294967296]}}"#
        )
        .is_err());
    }
}
