// MIT.
use crate::{state::Owned, work};
use std::{collections::BTreeMap, hint::black_box, sync::Arc};

/// Where checkpoints are kept.
pub struct Home { pub path: String, pub files: BTreeMap<Arc<Owned>, ()> }
const _: () = assert!(size_of::<Home>() == 0x30);

impl Home {
    pub fn select(&self, height: u64) -> Option<(String, u64)> {
        self.exact(height)
    }
    #[inline(never)]
    fn exact(&self, height: u64) -> Option<(String, u64)> {
        work(self);
        black_box((self, height));
        black_box(None)
    }
}

