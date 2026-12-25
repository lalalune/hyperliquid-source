// Additional fields of the BOLE state, derived from 0x369a210 and 0x38e5d00.
#[repr(C)]
pub struct PositionEntry {
    pub token: u64,
    pub amounts: [u64; 4],
}

pub enum Positions {
    Ring(VecDeque<PositionEntry>),
    Tree(BTreeMap<u64, [u64; 4]>),
}

#[repr(C)]
pub struct User {
    pub positions: Positions,
    pub unread: [u64; 3],
}

#[repr(C)]
pub struct Lending {
    pub prefix: BoleState,
    pub unread_80: u64,
    pub users: BTreeMap<[u8; 20], User>,
}

const _: () = {
    assert!(size_of::<PositionEntry>() == 40);
    assert!(size_of::<User>() == 56);
    assert!(std::mem::offset_of!(Lending, users) == 0x88);
};

static EMPTY: std::sync::LazyLock<User> = std::sync::LazyLock::new(|| User {
    positions: Positions::Ring(VecDeque::new()),
    unread: [0; 3],
});

impl Lending {
    // Model just the tree case and eager default at this call boundary.
    #[inline(never)]
    pub fn user(&self, key: [u8; 20]) -> &User {
        self.users.get(&key).unwrap_or(&EMPTY)
    }
}
