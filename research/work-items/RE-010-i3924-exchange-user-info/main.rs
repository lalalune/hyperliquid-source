use ext::*;
pub struct Users(std::collections::HashMap<User, Info>);
impl Users {
    #[inline(never)]
    fn get(&self, u: &User) -> Option<&Info> { self.0.get(u) }
}
#[repr(C)]
pub struct Exchange { pad0: [u8; 0x14d8], users: Users, rest: [u8; 0x100] }
impl Exchange {
    #[inline(never)]
    pub fn user_info(&self, u: &User) -> &Info { self.users.get(u).unwrap_or(&*DEFAULT) }
}
fn main() {
    let ex: &Exchange = std::hint::black_box(None::<&Exchange>).unwrap();
    std::hint::black_box(ex.user_info(&User([0; 20])));
}
