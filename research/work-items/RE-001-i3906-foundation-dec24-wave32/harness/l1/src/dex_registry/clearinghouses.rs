use crate::{clearinghouse::Clearinghouse, dex_registry::Error}; // node panic location 11:29 fixes `unwrap`
#[repr(C)] pub struct Clearinghouses { pub x: [u64; 248], pub rows: Vec<Clearinghouse> }
impl Clearinghouses {
    #[inline]
    pub fn of(&self, asset: u64) -> &Clearinghouse {
        let dex = (asset / 10_000) as usize;
        self.rows.get(dex).ok_or(Error::NoDex)



                           .unwrap()
    }
}
