mod rpc {
    use alloy_eips::{BlockId,BlockNumberOrTag as Number};
    use alloy_primitives::{Address,U256,U64};
    macro_rules! readers {
        ($($name:ident { $($fields:tt)* })*) => {
            $(mod $name {
                use super::*;
                #[derive(serde::Deserialize)]
                #[allow(dead_code)]
                pub struct ParamsObject { $($fields)* }
            })*
            #[inline(never)]
            pub fn read(raw:&str) {
                $(let _ = std::hint::black_box(serde_json::from_str::<$name::ParamsObject>(raw));)*
            }
        }
    }
    readers! {
        at_1f2ab10 { address: Address }
        at_1f5cc20 { address: Address, #[serde(alias="blockId")] block_id: Option<BlockId> }
        at_1f87830 { address: Address, #[serde(alias="blockId")] block_id: Option<BlockId> }
        at_1f970a0 { address: Address, #[serde(alias="blockId")] block_id: Option<BlockId> }
        at_1f4f020 { address: Address, index: U256, #[serde(alias="blockId")] block_id: Option<BlockId> }
        at_1ebbd40 { number: Number, index: U64 }
        at_1f8bba0 { number: Number, full: bool }
        at_1e94260 { number: Number }
    }
}
pub use rpc::read;
