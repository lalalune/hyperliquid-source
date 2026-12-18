//! Acting for another account through `vaultAddress`: the end of the lookup of
//! signers at `0x5921e20` of node #115. It runs for the whole block before the
//! first action (`0x5a052ed`), after the key has given its account.
//!
//! `0x36c2fa0` puts each action in one of three classes. Those of class 2 cannot
//! name another account. On the testnet and the mainnet, HLP can be named only by
//! three vault actions. Then a vault is looked up (`0x55e8d30`), and else a
//! sub-account (`+0x3ca0`), whose owner has to be the account of the key. Only
//! class 0 acts for a sub-account. For a vault, the assets of the action have to
//! be perpetuals of the first DEX (`0x4d90ba0`), and the account of the key has to
//! lead it. The account that it names takes the place of the account of the key
//! at `+3`, which the handler gets (`0x22ec9e1`).

use action_wire::Address;
use exchange::action_dispatch::checks::{DexState, Market, TradingState};
use exchange::action_dispatch::selection::{DispatchError, SelectorState};
use global_constants::ChainName;

/// Indices (`tag - 0x86`) that `0x36c2fa0` puts in class 0: trading.
pub(crate) const TRADING: [usize; 19] = [0, 2, 3, 4, 10, 12, 14, 18, 28, 35, 36, 37, 38, 39, 72, 74, 78, 79, 89];
/// Class 1: `createVault`, `netChildVaultPositions`, `vaultDistribute`,
/// `vaultModify` and `vaultTransfer`.
pub(crate) const VAULT: [usize; 5] = [7, 13, 42, 43, 44];
/// `multiSig` takes the class of the action that it holds.
pub(crate) const MULTI_SIG: usize = 52;
/// The bits of `0x100000002080` (`0x59223b1`): `createVault`,
/// `netChildVaultPositions` and `vaultTransfer`.
pub(crate) const HLP_ACTIONS: [usize; 3] = [7, 13, 44];
/// HLP on the testnet (`0x93801d`) and the mainnet (`0x938031`).
pub(crate) const HLP_TESTNET: Address = *b"\xa1\x50\x99\xa3\x0b\xbf\x2e\x68\x94\x2d\x6f\x4c\x43\xd7\x0d\x04\xfa\xea\xb0\xa0";
pub(crate) const HLP_MAINNET: Address = *b"\xdf\xc2\x4b\x07\x7b\xc1\x42\x5a\xd1\xde\xa7\x5b\xcb\x6f\x81\x58\xe1\x0d\xf3\x03";

/// `0x59222ad`: the action cannot name another account.
pub(crate) const TAG_NOT_FOR_ANOTHER: u16 = 0x15;
/// `0x59226c7`: neither a vault nor a sub-account.
pub(crate) const TAG_UNKNOWN_ACCOUNT: u16 = 7;
/// `0x59225d0`: the sub-account has another owner.
pub(crate) const TAG_NOT_THE_OWNER: u16 = 0xeb;
/// `0x592272f`: a vault action for a sub-account.
pub(crate) const TAG_VAULT_ACTION: u16 = 0xea;
/// `0x5922717`: the account of the key does not lead the vault.
pub(crate) const TAG_NOT_THE_LEADER: u16 = 0x80;
/// `0x46aadf7`: no perpetual with that asset.
pub(crate) const TAG_NO_ASSET: u16 = 0x64;
/// `0x4d90cdd`: over 10,000 rows of a cancel or a `batchModify`.
pub(crate) const TAG_TOO_LONG: u16 = 0x158;
/// The rows that `0x4d90ba0` allows in a cancel or a `batchModify`.
pub(crate) const MAX_ROWS: usize = 10_000;

/// An action that names another account.
pub(crate) struct Action<A> {
    /// Its index, `tag - 0x86`.
    pub index: usize,
    pub named: Address,
    /// The account that the key acts for.
    pub account: Address,
    /// The assets that `0x4d90ba0` reads, or its tag. Read only for a vault.
    pub assets: A,
}

/// The class of `0x36c2fa0`, or `None` for `multiSig`.
pub(crate) fn class(index: usize) -> Option<u8> {
    if index == MULTI_SIG {
        None
    } else if TRADING.contains(&index) {
        Some(0)
    } else if VAULT.contains(&index) {
        Some(1)
    } else {
        Some(2)
    }
}

/// The account that `action` acts for. `markets` is the number of perpetuals of
/// the first DEX, `leader` gives the leader of a vault, and `owner` the owner of
/// a sub-account. The outer error refuses the block.
pub(crate) fn resolve(
    chain: ChainName,
    action: Action<impl FnOnce() -> Result<Result<Vec<u32>, u16>, String>>,
    markets: usize,
    leader: impl Fn(&Address) -> Option<Address>,
    owner: impl Fn(&Address) -> Option<Address>,
) -> Result<Result<Address, u16>, String> {
    let Action { index, named, account, assets } = action;
    let Some(class) = class(index) else {
        return Err("a multiSig action that names another account is not implemented".into());
    };
    if class == 2 {
        return Ok(Err(TAG_NOT_FOR_ANOTHER));
    }
    let hlp = match chain {
        ChainName::Testnet => Some(HLP_TESTNET),
        ChainName::Mainnet => Some(HLP_MAINNET),
        ChainName::Local | ChainName::Sandbox => None,
    };
    if hlp == Some(named) && !HLP_ACTIONS.contains(&index) {
        return Ok(Err(TAG_NOT_FOR_ANOTHER));
    }
    if let Some(first) = leader(&named) {
        // A vault that leads it passes the lead on, once (`0x55e8e6f`).
        let leader = leader(&first).unwrap_or(first);
        let assets = match assets()? {
            Ok(assets) => assets,
            Err(tag) => return Ok(Err(tag)),
        };
        // `0x46aac00` looks each asset up, and the first error ends the loop.
        // Each perpetual adds the asset / 10,000 to the set of DEXs, from
        // which the first is taken out.
        for asset in assets {
            if let Err(tag) = perpetual(asset, markets)? {
                return Ok(Err(tag));
            }
        }
        return Ok(if leader == account { Ok(named) } else { Err(TAG_NOT_THE_LEADER) });
    }
    Ok(match owner(&named) {
        None => Err(TAG_UNKNOWN_ACCOUNT),
        Some(owner) if owner != account => Err(TAG_NOT_THE_OWNER),
        Some(_) if class == 1 => Err(TAG_VAULT_ACTION),
        Some(_) => Ok(named),
    })
}

/// `0x46aac00` for an asset of a vault, in a state that has the perpetuals of the
/// first DEX and no spot pair, outcome or other DEX, as all states here. So a spot
/// pair or an outcome gives `0x195`, and another DEX `0x64`. The outer error
/// refuses the block.
fn perpetual(asset: u32, markets: usize) -> Result<Result<(), u16>, String> {
    let state = TradingState { dexes: vec![DexState { market_count: markets, ..Default::default() }], ..Default::default() };
    match SelectorState::default().market(&state, asset) {
        Ok(Market::Perp(index)) if index < 10_000 => Ok(Ok(())),
        Ok(_) => Err("a spot pair or another DEX for a vault is not implemented".into()),
        Err(DispatchError::Rejected(tag)) => Ok(Err(tag)),
        Err(DispatchError::AssetOutOfRange(_)) => Ok(Err(TAG_NO_ASSET)),
        Err(error) => Err(format!("{error:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: Address = [1; 20];
    const SUB: Address = [2; 20];
    const VAULT_ADDRESS: Address = [3; 20];
    /// A vault that `VAULT_ADDRESS` leads.
    const CHILD: Address = [4; 20];
    const MARKETS: usize = 2;

    fn with(chain: ChainName, index: usize, named: Address, account: Address, assets: Result<Vec<u32>, u16>) -> Result<Result<Address, u16>, String> {
        let owner = |address: &Address| (*address == SUB).then_some(OWNER);
        let leader = |address: &Address| match *address {
            VAULT_ADDRESS => Some(OWNER),
            CHILD => Some(VAULT_ADDRESS),
            _ => None,
        };
        let action = Action { index, named, account, assets: || Ok(assets) };
        resolve(chain, action, MARKETS, leader, owner)
    }

    fn run(chain: ChainName, index: usize, named: Address, account: Address) -> Result<Result<Address, u16>, String> {
        with(chain, index, named, account, Ok(vec![]))
    }

    #[test]
    fn the_classes_cover_the_92_actions() {
        let classes: Vec<_> = (0..92).map(class).collect();
        assert_eq!(classes.iter().filter(|class| **class == Some(0)).count(), 19);
        assert_eq!(classes.iter().filter(|class| **class == Some(1)).count(), 5);
        assert_eq!(classes.iter().filter(|class| **class == Some(2)).count(), 67);
        assert_eq!(classes[MULTI_SIG], None);
    }

    #[test]
    fn the_checks_come_in_the_order_of_the_target() {
        let (order, usd_send, vault_transfer, create_vault) = (14, 40, 44, 7);
        let chain = ChainName::Testnet;
        // The class comes before all else.
        assert_eq!(run(chain, usd_send, SUB, OWNER), Ok(Err(0x15)));
        assert_eq!(run(chain, usd_send, VAULT_ADDRESS, OWNER), Ok(Err(0x15)));
        assert_eq!(run(chain, order, SUB, OWNER), Ok(Ok(SUB)));
        assert_eq!(run(chain, order, SUB, SUB), Ok(Err(0xeb)));
        assert_eq!(run(chain, order, OWNER, OWNER), Ok(Err(7)));
        assert_eq!(run(chain, vault_transfer, SUB, OWNER), Ok(Err(0xea)));
        assert_eq!(run(chain, vault_transfer, SUB, SUB), Ok(Err(0xeb)));
        // HLP of each chain.
        assert_eq!(run(chain, order, HLP_TESTNET, OWNER), Ok(Err(0x15)));
        assert_eq!(run(chain, create_vault, HLP_TESTNET, OWNER), Ok(Err(7)));
        assert_eq!(run(chain, order, HLP_MAINNET, OWNER), Ok(Err(7)));
        assert_eq!(run(ChainName::Mainnet, order, HLP_MAINNET, OWNER), Ok(Err(0x15)));
        assert_eq!(run(ChainName::Mainnet, vault_transfer, HLP_MAINNET, OWNER), Ok(Err(7)));
        assert_eq!(run(ChainName::Local, order, HLP_TESTNET, OWNER), Ok(Err(7)));
        assert!(run(chain, MULTI_SIG, SUB, OWNER).is_err());
    }

    #[test]
    fn a_vault_takes_actions_of_its_leader_on_the_first_dex() {
        let (order, vault_transfer) = (14, 44);
        let chain = ChainName::Testnet;
        let assets = |assets: &[u32]| Ok(assets.to_vec());
        // Vault actions too, unlike for a sub-account.
        assert_eq!(run(chain, vault_transfer, VAULT_ADDRESS, OWNER), Ok(Ok(VAULT_ADDRESS)));
        assert_eq!(with(chain, order, VAULT_ADDRESS, OWNER, assets(&[0, 1, 1])), Ok(Ok(VAULT_ADDRESS)));
        assert_eq!(with(chain, order, VAULT_ADDRESS, SUB, assets(&[0])), Ok(Err(0x80)));
        // The assets come before the leader, and the first error ends them.
        assert_eq!(with(chain, order, VAULT_ADDRESS, SUB, assets(&[2])), Ok(Err(0x64)));
        assert_eq!(with(chain, order, VAULT_ADDRESS, OWNER, assets(&[1, 9_999, 10_000])), Ok(Err(0x64)));
        // There is no spot pair, outcome or second DEX.
        assert_eq!(with(chain, order, VAULT_ADDRESS, OWNER, assets(&[10_000, 2])), Ok(Err(0x195)));
        assert_eq!(with(chain, order, VAULT_ADDRESS, OWNER, assets(&[0, 109_999])), Ok(Err(0x195)));
        assert_eq!(with(chain, order, VAULT_ADDRESS, OWNER, assets(&[110_000, 10_000])), Ok(Err(0x64)));
        assert_eq!(with(chain, order, VAULT_ADDRESS, OWNER, assets(&[99_999_999])), Ok(Err(0x64)));
        assert_eq!(with(chain, order, VAULT_ADDRESS, SUB, assets(&[100_000_000])), Ok(Err(0x195)));
        assert_eq!(with(chain, order, VAULT_ADDRESS, SUB, Err(0x158)), Ok(Err(0x158)));
        // The leader of a vault that leads another one acts for both.
        assert_eq!(run(chain, order, CHILD, OWNER), Ok(Ok(CHILD)));
        assert_eq!(run(chain, order, CHILD, VAULT_ADDRESS), Ok(Err(0x80)));
        // The class and HLP come first.
        let hlp = |address: &Address| (*address == HLP_TESTNET).then_some(OWNER);
        let action = Action { index: order, named: HLP_TESTNET, account: OWNER, assets: || Ok(Ok(vec![])) };
        assert_eq!(resolve(chain, action, MARKETS, hlp, |_| None), Ok(Err(0x15)));
        let action = Action { index: vault_transfer, named: HLP_TESTNET, account: OWNER, assets: || Ok(Ok(vec![])) };
        assert_eq!(resolve(chain, action, MARKETS, hlp, |_| None), Ok(Ok(HLP_TESTNET)));
    }
}
