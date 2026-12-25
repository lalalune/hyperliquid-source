//! Spot metadata lookups (node 115 file l1/src/spot_meta.rs).
//!
//! Node 115 reports the token lookup unwrap at l1/src/spot_meta.rs:119:33. The impl block below
//! puts it on that line and column (set by padding); the other lines of that file are not
//! recovered.

use crate::{SpotMeta, TokenInfo};












































































































impl SpotMeta {
    #[inline(always)]
    pub(crate) fn token_info(&self, i: usize) -> &TokenInfo {
        self.token_infos.get(i).unwrap()
    }
}
