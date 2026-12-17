//! Perpetual status metadata for #115 0x5181da0 and 0x5182b60.
use super::{
    dispatch::Taken,
    spot::{Status, project},
};

use std::alloc::Layout;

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
    Name(Layout),
    Asset,
    Decimals,
}

impl Market<'_> {
    /// A mismatched descriptor or absent local asset yields an empty name.
    /// Only the scale consumers require a matching asset.
    pub fn build(&self, row: &Taken) -> Result<Status, Error> {
        self.build_with_name(row, |_| true)
    }

    fn build_with_name(
        &self,
        row: &Taken,
        allocate: impl FnOnce(Layout) -> bool,
    ) -> Result<Status, Error> {
        let key = row.selection();
        let asset = self
            .assets
            .get((key % 10_000) as usize)
            .filter(|_| key / 10_000 == self.id);
        let source = asset.map_or("", |a| a.name);
        let mut name = String::new();
        if !source.is_empty() {
            let layout = Layout::for_value(source);
            if !allocate(layout) || name.try_reserve_exact(source.len()).is_err() {
                return Err(Error::Name(layout));
            }
            name.push_str(source);
        }
        let size = || asset.map(|a| a.size_decimals).ok_or(Error::Asset);
        project(row, name, 1e6, size, || {
            6u8.checked_sub(size()?).ok_or(Error::Decimals)
        })
    }
}

use super::dispatch::{Event, State, try_dispatch};

#[derive(Debug, PartialEq, Eq)]
pub enum DispatchError<E> {
    Missing,
    Market(u64),
    Build(Error),
    Append(E),
}

/// #115 visitors 0x5a17dd0 and 0x5a18190. The removed row can select a
/// different market than the pending filter. A failed build consumes the
/// row but leaves earlier events intact and does not request event storage.
pub fn dispatch<E>(
    markets: &[Market<'_>],
    state: &mut State,
    wanted: u64,
    moment: [u8; 12],
    append: impl FnMut(Event<Status>) -> Result<(), E>,
) -> Result<(), DispatchError<E>> {
    dispatch_with_names(markets, state, wanted, moment, |_| true, append)
}

/// The allocation decision at 0x5181e7c or 0x5182c3b precedes all
/// scale checks. A rejection reports the allocator error boundary,
/// without assuming that the native handler returns.
pub fn dispatch_with_names<E>(
    markets: &[Market<'_>],
    state: &mut State,
    wanted: u64,
    moment: [u8; 12],
    mut allocate: impl FnMut(Layout) -> bool,
    mut append: impl FnMut(Event<Status>) -> Result<(), E>,
) -> Result<(), DispatchError<E>> {
    try_dispatch(state, wanted, |state, address, key| {
        let row = state.take(address, key).ok_or(DispatchError::Missing)?;
        let index = row.selection() / 10_000;
        let market = markets
            .get(index as usize)
            .ok_or(DispatchError::Market(index))?;
        let status = market
            .build_with_name(&row, &mut allocate)
            .map_err(DispatchError::Build)?;
        append(Event {
            tag: 4,
            status,
            reason: (1 << 63) + 1,
            key,
            moment,
            address: *address,
        })
        .map_err(DispatchError::Append)
    })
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
