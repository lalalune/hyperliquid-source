//! Spot metadata: pairs at +0, tokens at +0x18.
use crate::err::L1Error;
use staking::User;

#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    _rest: [u64; 2],
}
#[repr(C)]
pub struct TokenInfo {
    _head: [u64; 0x28],
    _flags: [u8; 2],
    pub deployer: Option<User>,
}
const _: [(); 0x158] = [(); std::mem::size_of::<TokenInfo>()];
const _: [(); 0x142] = [(); std::mem::offset_of!(TokenInfo, deployer)];
#[repr(C)]
pub struct SpotMeta {
    pub universe: Vec<SpotInfo>,
    pub tokens: Vec<TokenInfo>,
}

impl SpotMeta {
    pub fn token(&self, token: usize) -> &TokenInfo {
        self.tokens.get(token).unwrap()
    }
    pub fn spot(&self, spot: usize) -> &SpotInfo {
        &self.universe[spot]
    }
    pub fn check_token(&self, token: usize) -> Result<usize, L1Error> {
        if token >= self.tokens.len() {
            return Err(L1Error::InvalidToken);
        }
        Ok(token)
    }
    pub fn check_spot(&self, spot: usize) -> Result<usize, L1Error> {
        if spot >= 10_000 || spot >= self.universe.len() {
            return Err(L1Error::InvalidSpot(spot));
        }
        Ok(spot)
    }
}

/// Range test of an index from the wire.
pub fn wire_spot(spot: usize) -> Result<usize, L1Error> {
    if spot < usize::MAX / 20 {
        Ok(spot)
    } else {
        Err(L1Error::SpotOutOfRange(spot))
    }
}
