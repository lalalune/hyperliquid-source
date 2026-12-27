//! 0x2bb68e0 and 0x2bb48c0: the generic step that runs all attempts. It has a codegen unit of its own and is too large to be imported.
use crate::bole::attempts::Done;
use base::{Error, UserBole};

#[cfg_attr(feature = "apart", inline(never))]
pub(crate) fn attempts<F: FnOnce(&UserBole) -> Result<Option<Done>, Error>>(user: &UserBole, run: F) -> Result<Option<Done>, Error> {
    run(user)
}
