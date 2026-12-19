//! Keep the recursive box and its nontrivial payloads visible in saved objects.
use node115_alt_trading_action_deserialize::{
    deploy::{Hip3DeployAction, SpotDeployAction},
    payloads::*,
    types::TwapDetailsWire,
    vote_global::{ValidatorL1VoteAction, VoteGlobalAction},
    Action,
};
use std::{hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const _: () = assert!(size_of::<Action>() == 240);

macro_rules! keep {
    ($($t:ty),+ $(,)?) => { $(black_box(drop_in_place::<$t> as unsafe fn(*mut $t));)+ }
}

fn main() {
    keep!(
        Box<Action>,
        VoteGlobalAction,
        ValidatorL1VoteAction,
        Hip3DeployAction,
        SpotDeployAction,
        SetGlobalAction,
        SendAssetAction,
        OutcomeDeployAction,
        AgentSendAssetAction,
        ValidatorL1UpdateReferenceOracleAction,
        SendToEvmWithDataAction,
        TwapDetailsWire,
    );
}
