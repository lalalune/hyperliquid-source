//! The user's account abstraction as #115 reads it: five variants with eleven names (table 0x642f2b0). The crate's own
//! `types::Abstraction` knows one name per variant only. The two actions have the fields of `payloads.rs`.
use node115_alt_trading_action_deserialize::types::{Address, Chain, Nonce, U256};
use serde::Deserialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Deserialize)]
pub enum UserAbstraction {
    #[serde(rename = "d", alias = "default", alias = "dexAbstraction", alias = "e")]
    Default,
    #[serde(rename = "disabled", alias = "i")]
    Disabled,
    #[serde(rename = "z")]
    Z,
    #[serde(rename = "u", alias = "unifiedAccount")]
    UnifiedAccount,
    #[serde(rename = "p", alias = "portfolioMargin")]
    PortfolioMargin,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserSetAbstractionAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub abstraction: UserAbstraction,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentSetAbstractionAction {
    pub abstraction: UserAbstraction,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    UserSetAbstraction(UserSetAbstractionAction),
    AgentSetAbstraction(AgentSetAbstractionAction),
}

fn action(b: &str) -> serde_json::Result<Action> {
    serde_json::from_str(b)
}
fn plain(b: &str) -> serde_json::Result<UserAbstraction> {
    serde_json::from_str(b)
}
fn bytes(b: &[u8]) -> serde_json::Result<Action> {
    serde_json::from_slice(b)
}
fn main() {
    black_box(action as fn(_) -> _);
    black_box(bytes as fn(_) -> _);
    black_box(plain as fn(_) -> _);
}
