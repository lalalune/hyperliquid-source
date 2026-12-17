//! Keep the real vote and nested outcome drop paths in the linked image for static inspection.
use node115_alt_trading_action_deserialize::{
    outcome::OutcomeDeployOperation, vote_global::ValidatorL1VoteAction,
};
use std::{hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(drop_in_place::<ValidatorL1VoteAction> as unsafe fn(*mut ValidatorL1VoteAction));
    black_box(drop_in_place::<OutcomeDeployOperation> as unsafe fn(*mut OutcomeDeployOperation));
    #[cfg(feature = "settlement")]
    {
        use node115_alt_trading_action_deserialize::outcome::SettleOutcomeArgs;
        black_box(drop_in_place::<SettleOutcomeArgs> as unsafe fn(*mut SettleOutcomeArgs));
    }
    #[cfg(feature = "question")]
    {
        use node115_alt_trading_action_deserialize::outcome::RegisterTokensAndQuestionArgs as Question;
        black_box(drop_in_place::<Question> as unsafe fn(*mut Question));
    }
    #[cfg(feature = "keywords")]
    {
        use node115_alt_trading_action_deserialize::outcome::UnvalidatedNamedOutcomeTemplateInstance as Keywords;
        black_box(drop_in_place::<Keywords> as unsafe fn(*mut Keywords));
    }
    // Also instantiate an ordinary map over the settlement keys. This keeps
    // LLVM from folding the entire key destructor into drop_key_val.
    type SettlementMap = std::collections::BTreeMap<
        node115_alt_trading_action_deserialize::outcome::SettleOutcomeArgs,
        (),
    >;
    black_box(drop_in_place::<SettlementMap> as unsafe fn(*mut SettlementMap));
}
