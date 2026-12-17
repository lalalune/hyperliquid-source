//! Normal continuation of 0x2bdd3b0 after caller_address.
//! See RE-001-node115-part-vaults-03-proof for the two other layouts.

use node115_vault_address::{caller_address, ADDRESS_LEN};
pub use node115_vault_address::{CallerReject, CreateVaultRequest};

type Address = [u8; ADDRESS_LEN];

/// Result of looking up the original creator. The tree path supplies the
/// matched mode directly. The indexed path still has to translate RDX.
/// Supply a valid ring (head below capacity, length at most capacity).
/// Only occupied modes are read. Unused slots may hold arbitrary values.
pub enum CreatorLookup<'a> {
    Tree(Option<u32>),
    Indexed {
        status: u8,
        index: usize,
        head: usize,
        len: usize,
        physical_modes: &'a [u32],
    },
}

impl CreatorLookup<'_> {
    fn mode(self) -> Option<u32> {
        match self {
            Self::Tree(mode) => mode,
            Self::Indexed {
                status,
                index,
                head,
                len,
                physical_modes,
            } => {
                // 0x2bdd6f8..0x2bdd72e tests AL bit zero, then unsigned rank.
                if status & 1 != 0 || index >= len {
                    return None;
                }
                let capacity = physical_modes.len();
                let sum = head.wrapping_add(index);
                let slot = if sum >= capacity { sum - capacity } else { sum };
                Some(physical_modes[slot])
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CreationReject {
    Request(CallerReject),
    CreatorModeTwo,
    OtherCreatorMode,
    AddressPresent,
}

impl CreationReject {
    pub fn tag(&self) -> Option<u16> {
        match self {
            Self::Request(reason) => reason.tag(),
            Self::CreatorModeTwo => Some(0x81),
            Self::OtherCreatorMode => Some(0x18),
            Self::AddressPresent => Some(0x1e),
        }
    }
}

/// Check the address up to the creation handoff. Assumes the initial state
/// gate passed and the normal continuation at 0x2bdd752. Supply logical keys
/// of consistent DEX and spot tables. Their native indexes are abstracted.
/// The lookup runs only after the request passes, with the original creator.
pub fn check_creation_address<'a>(
    creator: &Address,
    request: &CreateVaultRequest,
    lookup: impl FnOnce(&Address) -> CreatorLookup<'a>,
    dex_keys: &[&[Address]],
    spot_keys: &[Address],
) -> Result<Address, CreationReject> {
    let address = caller_address(creator, request).map_err(CreationReject::Request)?;
    if let Some(mode) = lookup(creator).mode() {
        return Err(if mode == 2 {
            CreationReject::CreatorModeTwo
        } else {
            CreationReject::OtherCreatorMode
        });
    }
    if dex_keys.iter().any(|keys| keys.contains(&address)) || spot_keys.contains(&address) {
        return Err(CreationReject::AddressPresent);
    }
    Ok(address)
}
