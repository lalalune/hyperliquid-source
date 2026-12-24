use i890_base::{Address, L1Map};

pub struct Row { pub a: [u64; 4] }
pub struct Row2 { pub b: [u64; 4] }

#[repr(C)]
pub struct Sub {
    pub head: [u64; 11],
    pub ids: L1Map<u64, Row2>,
    pub mid: [u64; 2],
    pub users: L1Map<Address, Row>,
    pub tail: [u64; 4],
}

impl Sub {
    #[inline(never)]
    pub fn check(&self, mut user: Address, id: u64, strict: bool) -> bool {
        user.0[1] ^= 1;
        std::hint::black_box((&mut user, id, strict));
        self.users.contains_key(&user) && (id > 3 || !strict)
    }
}

pub struct Other { pub m: L1Map<u64, Row> }

impl Other {
    #[inline(never)]
    pub fn has(&self, id: u64) -> bool { self.m.contains_key(&id) }
}
