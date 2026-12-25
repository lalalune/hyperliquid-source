//! Node #115 0x434b9f0: turns the `HyperEvm` a checkpoint reader returned into the live one with its tables open.
use crate::{node::*, state::{L1Map, User, Wei}, *};
use std::{collections::VecDeque, sync::Arc};
/// Database home whose restore is prepared; only its size and its move into the callee are observed here.
pub struct OwnedHome(pub [u64; 6]);
/// Shared table router. Only the handle passes through this function.
pub struct Hub(pub u64);
pub use crate::node::HyperEvm;
/// Selected checkpoint; the caller's copy owns one string.
pub struct Checkpoint(pub String);
/// Three tables and their cached hashes, 0x1b20 bytes; only the size and a niche as wide as that of an `Option<u64>` are used here.
pub struct Tables { pub marker: Option<u64>, pub rest: [u64; 0x1b10 / 8] }
extern "Rust" {
    /// The target reaches the table loader through a pointer slot (0x64e9528).
    fn evm_restore_tables(hub: Arc<Hub>, row: &Checkpoint, mode: u32) -> Tables;
}
/// Stand-ins for the three separate functions in between; only their signatures are modelled.
mod callees {
    use super::*;
    use std::hint::black_box;
    #[inline(never)] pub(crate) fn prepare(home: OwnedHome) -> OwnedHome { println!("{:?}", black_box(&home.0)); home }
    #[inline(never)] pub(crate) fn dispatch(row: &Checkpoint, home: OwnedHome, mode: u32) -> OwnedHome { println!("{} {:?} {mode}", row.0, black_box(&home.0)); home }
    #[inline(never)] pub(crate) fn hub(home: OwnedHome, cache: Option<Arc<u64>>) -> Arc<Hub> { println!("{:?} {:?}", black_box(&home.0), cache); Arc::new(Hub(home.0[0])) }
}
pub struct LiveState { pub tables: Tables, pub block_hashes: L1Map<U256, B256> }
pub struct LiveEvm {
    pub state2: LiveState, pub latest_block2: EvmBlock, pub small_block_context: BuildBlockContext, pub big_block_context: BuildBlockContext,
    pub is_initialized: bool, pub l1_to_evm_native_token_queue: Vec<L1ToEvmNativeTokenTransfer>, pub l1_to_evm_erc20_queue: Vec<L1ToEvmErc20Transfer>,
    pub l1_transfers_enabled: bool, pub disabled_core_writer_actions: OwnedSet<(u8, usize)>, pub put: L1Map<User, Wei>, pub ul: bool, pub ub: U256,
    pub ft: VecDeque<L1ToEvmErc20Transfer>, pub mrb: Option<u64>, pub dt: bool,
}
impl LiveState {
    #[inline]
    fn restore(row: Checkpoint, state: EvmState, home: OwnedHome) -> Self {
        let EvmState { evm_db: _, block_hashes } = state;
        let prepared = callees::prepare(home);
        let home = callees::dispatch(&row, prepared, 1);
        let hub = callees::hub(home, None);
        LiveState { tables: unsafe { evm_restore_tables(hub, &row, 0) }, block_hashes }
    }
}
#[inline(never)]
pub fn restore(evm: HyperEvm, row: Checkpoint, home: OwnedHome) -> LiveEvm {
    let HyperEvm { state2, latest_block2, small_block_context, big_block_context, is_initialized,
        l1_to_evm_native_token_queue, l1_to_evm_erc20_queue, l1_transfers_enabled, disabled_core_writer_actions, put, ul, ub,
        ft, mrb, dt } = evm;
    LiveEvm { state2: LiveState::restore(row, state2, home), latest_block2, small_block_context, big_block_context,
        is_initialized, l1_to_evm_native_token_queue, l1_to_evm_erc20_queue, l1_transfers_enabled,
        disabled_core_writer_actions, put, ul, ub, ft, mrb, dt }
}
