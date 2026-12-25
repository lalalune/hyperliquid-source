//! node #115 0x448cd50: enable or disable one user in a HIP-3 perp DEX row's user map.
//! Clean-room reconstruction from the binary; names are inferred, not recovered.
use base::l1_map::L1Map;

/// #115 links prefixed jemalloc; the allocation in the error path goes through its __rust_alloc shim.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The row's kind word at +0x378: the Main DEX is the niche value i64::MIN.
pub enum DexKind {
    Main,
    Hip3(String),
}

/// Only the fields this method reads are modelled; the rest is padding of the measured width.
#[repr(C)]
pub struct PerpDex {
    pub head: [u64; 111],
    pub kind: DexKind,
    pub pad390: [u64; 15],
    /// +0x408: None is the niche i64::MIN + 1 of the hybrid map.
    pub users: Option<L1Map<[u8; 20], Option<(bool, bool)>>>,
}

/// Result<(), ExchangeError> uses tag 0x1a2 for Ok, as in #115.
#[repr(u16)]
pub enum ExchangeError {
    Msg(String) = 0,
    TooMany(String) = 0xf0,
    NotHip3 = 0x19e,
    Last = 0x1a1,
}

#[inline(never)]
pub fn set_user(dex: &mut PerpDex, user: &[u8; 20], enable: bool) -> Result<(), ExchangeError> {
    if matches!(dex.kind, DexKind::Main) {
        return Err(ExchangeError::NotHip3);
    }
    let Some(users) = dex.users.as_mut() else {
        return Err(ExchangeError::NotHip3);
    };
    if enable {
        if !users.contains_key(user) && users.len() >= 10_000 {
            return Err(ExchangeError::TooMany("too many users".to_string()));
        }
        let v = users.entry(*user).or_default();
        if v.is_none() {
            *v = Some((false, false));
        }
    } else if let Some(v) = users.get_mut(user) {
        *v = None;
    }
    Ok(())
}

fn main() {
    // #115 calls this method through a GOT slot; taking its address keeps the sret pointer in RAX.
    let f: fn(&mut PerpDex, &[u8; 20], bool) -> Result<(), ExchangeError> = set_user;
    std::hint::black_box(f);
}
