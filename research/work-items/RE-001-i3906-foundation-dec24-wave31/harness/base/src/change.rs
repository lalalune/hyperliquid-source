//! Node #115 0x36a1330: change the row of a key, or create it. MIT.
use crate::{
    l1_map::{entry::Entry, L1Map},
    row::*,
};

macro_rules! change {
    ($name:ident, $error:expr) => {
        #[inline(never)]
        pub fn $name(map: &mut L1Map<u64, Row>, key: u64, ctx: &Ctx, upd: &Update) -> Result<(), Error> {
            match map.entry(key) {
                Entry::Occupied(mut entry) => {
                    let Update { a, o, b, c, .. } = *upd;
                    let mut row = entry.get().clone();
                    apply(&mut row, &o, a, b, c);
                    let errors = problems(key, &row, ctx);
                    if !errors.is_empty() {
                        return Err($error);
                    }
                    apply(entry.get_mut(), &o, a, b, c);
                }
                Entry::Vacant(entry) => {
                    let at = &upd.at;
                    let Update { a, seq, b, c, o, .. } = *upd;
                    let row = create(&o, a, b, c, seq, at).ok_or($error)?;
                    let errors = problems(key, &row, ctx);
                    if !errors.is_empty() {
                        return Err($error);
                    }
                    entry.insert(row);
                }
            }
            Ok(())
        }
    };
}

change!(change, Error::E4);
// A second user of the same helpers, as a build device: it keeps `L1Map::entry` out of line.
change!(change_2, Error::E5);
