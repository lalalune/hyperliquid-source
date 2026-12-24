//! Spot state around the token metadata.
use crate::error::Error;
use crate::spot_meta::SpotMeta;
use base::L1Map;

#[derive(Clone, Copy, Default)]
pub struct Balance(pub u64, pub u64, pub u64);

#[repr(C)]
pub struct SpotUserState {
    pub balances: L1Map<usize, Balance>,
    pub b: [u64; 6],
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub extra: Option<usize>,
    pub meta: SpotMeta,
    pub users: Vec<SpotUserState>,
    pub b: [u64; 0x31],
    pub genesis: L1Map<usize, u64>,
    pub c: [u64; 0x42],
}

impl SpotClearinghouse {
    #[inline]
    pub fn check_before_genesis(&self, token: usize) -> Result<usize, Error> {
        if token >= self.meta.tokens.len() {
            return Err(Error::Token);
        }
        let tok = token;
        if tok == 0 || self.genesis.contains_key(&tok) {
            return Err(Error::Genesis("genesis already happened"));
        }
        Ok(tok)
    }
}
