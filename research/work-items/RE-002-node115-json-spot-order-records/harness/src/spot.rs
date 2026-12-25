//! The spot state as the node's first code region writes it.
use crate::parts::*;
use crate::record;

record! {
    /// Spot state.
    Spot {
        native_token: List<2, 21>,
        meta: Far<108, 22>,
        user_states: Seq<9, 23>,
        soh: Far<35, 24>,
        daily_exchange_scaled_and_raw_vlms: List<4, 25>,
        token_to_genesis: List<4, 26>,
        token_to_max_supply: List<4, 27>,
        token_fees_collected: List<4, 27>,
        evm_transfer_escrows: List<4, 28>,
        token_to_pending_evm_contract: List<4, 29>,
        pmr: Far<4, 30>,
        eec: Far<3, 31>,
        spot_dusting_opted_out_users: Seq<3, 32>,
        eebl: List<1, 33>,
    }
    writes meta user_states daily_exchange_scaled_and_raw_vlms token_to_genesis token_to_max_supply token_fees_collected native_token
        spot_dusting_opted_out_users evm_transfer_escrows eec eebl token_to_pending_evm_contract pmr soh
}
