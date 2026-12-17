//! Available-balance routine reconstructed from node 115 FDE 0x446bdd0 (names are placeholders).
use std::hint::black_box;
use std::sync::LazyLock;
use crate::Address;
use crate::qtys::{Wei, Ntl, Cfg, margin, is_special};
static DEFAULT_CFG: LazyLock<Cfg> = LazyLock::new(|| Cfg { pad: black_box([0; 15]) });
pub struct Ent { pub pad: [u64; 9], pub hold: u64 }
#[repr(C)]
pub struct Ch {
    pub pad0: [u64; 12],
    pub cfgs: Cfgs,
    pub ents: Ents,
    pub x: [u64; 4],
    pub rest: [u8; 0x509 - 0x168],
    pub flag: bool,
}
pub struct Cfgs { pub pad: [u64; 9] }
impl Cfgs {
    #[inline(never)]
    fn get(&self, a: &Address) -> Option<&Cfg> { black_box((self, a)); black_box(None) }
}
pub struct Ents { pub pad: [u64; 20] }
impl Ents {
    #[inline(never)]
    fn get(&self, a: &Address) -> Option<&Ent> { black_box((self, a)); black_box(None) }
}
impl Ch {
    #[inline(never)]
    pub fn avail(&self, user: &Address) -> Wei {
        let flag = self.flag;
        let key = *user;
        let cfg = self.cfgs.get(&key).unwrap_or(&DEFAULT_CFG);
        let p = margin(cfg, 0, 4, flag, &self.x, self);
        let ntl = p.a - Ntl::from(p.b);
        let held = if is_special(&user.0) { 0 } else { self.ents.get(user).map_or(0, |e| e.hold) };
        Wei((ntl.0.max(0) as u64).saturating_sub(held))
    }
}
pub fn anchor_nt(c: &Ch) { let u = black_box(Address([0; 20])); black_box(c.avail(&u)); }
