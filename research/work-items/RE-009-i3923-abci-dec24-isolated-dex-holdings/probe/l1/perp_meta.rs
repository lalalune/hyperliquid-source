use crate::{Dex, PerpInfo};

impl Dex {
    pub fn info(&self, asset: usize) -> &PerpInfo {
        self.find(asset).unwrap()
    }

    fn find(&self, asset: usize) -> Option<&PerpInfo> {
        if asset / 10_000 == self.index { self.infos.get(asset % 10_000) } else { None }
    }
}
