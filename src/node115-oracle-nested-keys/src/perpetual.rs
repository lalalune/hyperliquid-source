//! Perpetual status metadata for #115 0x5181da0 and 0x5182b60.
use super::{
    dispatch::Taken,
    spot::{Status, project},
};

pub struct Asset<'a> {
    pub name: &'a str,
    pub size_decimals: u8,
}

pub struct Market<'a> {
    pub id: u64,
    pub assets: &'a [Asset<'a>],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Asset,
    Decimals,
}

impl Market<'_> {
    /// A mismatched descriptor or absent local asset yields an empty name.
    /// Only the scale consumers require a matching asset.
    pub fn build(&self, row: &Taken) -> Result<Status, Error> {
        let key = row.selection();
        let asset = self
            .assets
            .get((key % 10_000) as usize)
            .filter(|_| key / 10_000 == self.id);
        let name = asset.map_or("", |a| a.name).to_owned();
        let size = || asset.map(|a| a.size_decimals).ok_or(Error::Asset);
        project(row, name, 1e6, size, || {
            6u8.checked_sub(size()?).ok_or(Error::Decimals)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_amount_and_missing_asset() {
        // #115 divsd at 0x5182f07 uses 0x4599a0 even without a local asset.
        let market = Market { id: 1, assets: &[] };
        let mut words = [0; 13];
        words[0] = 10_000;
        words[7] = 1_500_000;
        let status = market.build(&Taken::Live(words)).unwrap();
        assert_eq!(status.scaled, 1.5);
        assert!(status.symbol.is_empty());
        words[6] = 1;
        assert_eq!(market.build(&Taken::Live(words)).err(), Some(Error::Asset));
    }
}
