// Location established by the panic record at node #115 VA 0x648b990.
use super::{Dex, Error, R, State};

impl State {
    #[inline]
    fn first_native(&self) -> R<&Dex> {
        self.dexes.first().ok_or(Error::Missing)
    }
    #[inline]
    pub(super) fn native_dex(&self) -> &Dex {
        self.first_native().unwrap()
    }
}
