use addr::Address;
use std::fmt;
pub struct User(pub Address);
impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "User({})", { self.0 })
    }
}
#[unsafe(no_mangle)]
pub fn as_debug<'a>(user: &'a &&User) -> &'a dyn fmt::Debug {
    user
}
