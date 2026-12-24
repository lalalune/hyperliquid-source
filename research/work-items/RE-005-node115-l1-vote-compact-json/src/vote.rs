use crate::text::UnvalidatedText;
use actions::{unit::{Address, OutcomeDeployOperation, Token}, vg::{L1VoteText, PerpCoin, TokenName, Unvalidated, User}};
use serde::Serialize;

#[derive(Serialize)]
pub enum ValidatorL1VoteAction {
    D(L1VoteText),
    Q(User, bool),
    C(Unvalidated<TokenName>, User),
    P(UnvalidatedText, bool),
    G(Unvalidated<PerpCoin>, bool),
    O(OutcomeDeployOperation),
    #[serde(rename_all = "camelCase")]
    E {
        token: Unvalidated<Token>,
        technical_staker: User,
        treasury_staker: User,
        treasury_evm_address: Address,
        evm_rebalance_contract: Address,
    },
}
