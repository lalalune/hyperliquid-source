use core::fmt;
use uaddr::Addr;
pub struct User(pub Addr);
#[inline(never)]
pub fn fmt_refref_user(v: &&&User, f: &mut fmt::Formatter) -> fmt::Result {
    let a = v.0;
    write!(f, "User({a})")
}
type F = fn(&&&User, &mut fmt::Formatter) -> fmt::Result;
impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { let g: F = std::hint::black_box(fmt_refref_user); g(&&self, f) }
}
fn main() {
    let u = User(Addr(std::hint::black_box([7u8; 20])));
    std::hint::black_box(format!("{:?}", u));
}
