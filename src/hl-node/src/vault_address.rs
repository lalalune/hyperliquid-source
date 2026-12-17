//! Acting for another account through `vaultAddress`: the end of the lookup of
//! signers at `0x5921e20` of node #115. It runs for the whole block before the
//! first action (`0x5a052ed`), after the key has given its account.
//!
//! `0x36c2fa0` puts each action in one of three classes. Those of class 2 cannot
//! name another account. On the testnet and the mainnet, HLP can be named only by
//! three vault actions. Then a vault is looked up (`0x55e8d30`), and else a
//! sub-account (`+0x3ca0`), whose owner has to be the account of the key. Only
//! class 0 acts for a sub-account. The account that it names takes the place of
//! the account of the key at `+3`, which the handler gets (`0x22ec9e1`).

use action_wire::Address;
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

/// The account that the action of variant `index` acts for, when it names
/// `named` and the key acts for `account`. The outer error refuses the block.
pub(crate) fn resolve(
    chain: ChainName,
    index: usize,
    named: Address,
    account: Address,
    is_vault: impl Fn(&Address) -> bool,
    owner: impl Fn(&Address) -> Option<Address>,
) -> Result<Result<Address, u16>, String> {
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
    if is_vault(&named) {
        // `0x4d90ba0` gives the perpetual DEXs of the assets that the action
        // names, and only the first is allowed. Then the account of the key
        // has to lead the vault.
        return Err("acting for a vault is not implemented".into());
    }
    Ok(match owner(&named) {
        None => Err(TAG_UNKNOWN_ACCOUNT),
        Some(owner) if owner != account => Err(TAG_NOT_THE_OWNER),
        Some(_) if class == 1 => Err(TAG_VAULT_ACTION),
        Some(_) => Ok(named),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: Address = [1; 20];
    const SUB: Address = [2; 20];
    const VAULT_ADDRESS: Address = [3; 20];

    fn run(chain: ChainName, index: usize, named: Address, account: Address) -> Result<Result<Address, u16>, String> {
        let owner = |address: &Address| (*address == SUB).then_some(OWNER);
        resolve(chain, index, named, account, |address| *address == VAULT_ADDRESS, owner)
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
        assert!(run(chain, order, VAULT_ADDRESS, OWNER).is_err());
        // HLP of each chain.
        assert_eq!(run(chain, order, HLP_TESTNET, OWNER), Ok(Err(0x15)));
        assert_eq!(run(chain, create_vault, HLP_TESTNET, OWNER), Ok(Err(7)));
        assert_eq!(run(chain, order, HLP_MAINNET, OWNER), Ok(Err(7)));
        assert_eq!(run(ChainName::Mainnet, order, HLP_MAINNET, OWNER), Ok(Err(0x15)));
        assert_eq!(run(ChainName::Mainnet, vault_transfer, HLP_MAINNET, OWNER), Ok(Err(7)));
        assert_eq!(run(ChainName::Local, order, HLP_TESTNET, OWNER), Ok(Err(7)));
        assert!(run(chain, MULTI_SIG, SUB, OWNER).is_err());
    }
}
