//! Data that the two readers 0x1e8fbd0 and 0x4010050 of a Vault's user state name: the &str record of the text
//! serde expects (0x64200b8, 0x647b3a8) and the vtable of a field-less visitor as `dyn Expected` (0x6424d70, 0x647fda0).
#![crate_type = "lib"]
use std::fmt;

pub trait Expected { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result; }
pub struct UserStateVisitor;
impl Expected for UserStateVisitor {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct UserState") }
}
#[unsafe(no_mangle)]
pub static R_USER_STATE_4: &str = "struct UserState with 4 elements";
#[unsafe(no_mangle)]
pub static V_USER_STATE: &(dyn Expected + Sync) = &UserStateVisitor;
