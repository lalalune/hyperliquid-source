//! Context routing from the position caller at #115 0x2c7fd80.
use super::{CallerStop, PositionScan, TierStore};
use CallerStop::ContextSnapshot;

/// Address of the record pointed to by [RSI], plus the relocated tier globals.
/// All pointers are opaque addresses in the supplied immutable snapshot.
pub struct PositionContext {
    pub record: u64,
    pub builtin_base: u64,
    pub guard: u32,
}

pub(super) fn word(data: &[u8], offset: usize) -> Result<u64, CallerStop> {
    Ok(u64::from_le_bytes(
        data.get(offset..offset + 8)
            .ok_or(ContextSnapshot)?
            .try_into()
            .unwrap(),
    ))
}

fn records<'a, const N: usize>(
    context: &[u8],
    offset: usize,
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<&'a [[u8; N]], CallerStop> {
    let count = word(context, offset + 8)? as usize;
    if count == 0 {
        return Ok(&[]);
    }
    resolve(word(context, offset)?)
        .and_then(|bytes| bytes.as_chunks::<N>().0.get(..count))
        .ok_or(ContextSnapshot)
}

impl PositionContext {
    /// Requires complete asset and mark arrays. The mode-zero callback models
    /// the pair of calls at 0x2c80013/23 and returns the pointed-to word.
    /// The second callback supplies 0x3beb700's result for the selected group.
    pub fn project<'a>(
        &self,
        position: &[u8; 60],
        asset: u64,
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
        mode_zero: impl FnOnce(u64, u64, u64, &[u8; 20]) -> i64,
        available: impl FnOnce(u64, &[u8; 20]) -> i64,
    ) -> Result<Option<PositionScan>, CallerStop> {
        self.with_available(
            position,
            asset,
            &resolve,
            |s, d, g, u| Ok(mode_zero(s, d, g, u)),
            |_, addr, user, _| Ok(available(addr, user)),
        )
    }

    pub(super) fn with_available<'a>(
        &self,
        position: &[u8; 60],
        asset: u64,
        resolve: &impl Fn(u64) -> Option<&'a [u8]>,
        mode_zero: impl FnOnce(u64, u64, u64, &[u8; 20]) -> Result<i64, CallerStop>,
        available: impl FnOnce(&TierStore<'_>, u64, &[u8; 20], u64) -> Result<i64, CallerStop>,
    ) -> Result<Option<PositionScan>, CallerStop> {
        if word(position, 16)? == 0 {
            return Ok(None);
        }
        let read = |addr| resolve(addr).ok_or(ContextSnapshot);
        let record = read(self.record)?;
        let route = read(word(record, 0)?)?;
        let (state, direct) = if *route.first().ok_or(ContextSnapshot)? == 0 {
            (word(route, 8)?, word(record, 8)?)
        } else {
            (0, word(record, 16)?)
        };
        let user: &[u8; 20] = read(word(record, 24)?)?
            .first_chunk()
            .ok_or(ContextSnapshot)?;
        let mut r8 = 0;
        let address = if state == 0 {
            direct
        } else {
            let index = asset / 10_000;
            if position[..4] == [0; 4] {
                r8 = mode_zero(state, direct, index, user)?;
            }
            let table = read(state)?;
            if index >= word(table, 0x1340)? {
                return Err(CallerStop::GroupIndex);
            }
            word(table, 0x1338)?
                .checked_add(index * 0x510)
                .ok_or(ContextSnapshot)?
        };
        let context = read(address)?;
        let store = TierStore {
            context: context.first_chunk().ok_or(ContextSnapshot)?,
            builtin_base: self.builtin_base,
            guard: self.guard,
        };
        let marks = records(context, 0x150, resolve)?;
        let assets = records(context, 8, resolve)?;
        super::caller::project_with_rows(
            position,
            asset,
            word(context, 0x50)?,
            marks,
            assets,
            (state != 0).then_some(|| {
                let mark = u64::from_le_bytes(
                    marks[(asset % 10_000) as usize][32..40].try_into().unwrap(),
                );
                Ok((available(&store, address, user, mark)?, r8))
            }),
            |key| {
                let selected = store.select(key, resolve).map_err(CallerStop::Selection)?;
                super::descriptor::selected_rows(selected, resolve).map_err(CallerStop::Tier)
            },
        )
    }
}
