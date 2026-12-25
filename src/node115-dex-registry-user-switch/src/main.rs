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
#[derive(Debug)]
pub enum ExchangeError {
    Msg(String) = 0,
    TooMany(String) = 0xf0,
    Inactive = 0x19d,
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

/// Outer handler tags. Only the error value is modelled, not the full ABI payload.
#[repr(u8)]
#[derive(Debug)]
pub enum UserReply {
    Applied = 0x0e,
    Failed(ExchangeError) = 0x0f,
}

/// Post-lookup branch shared by #115 0x2c4d777, 0x55b88a7 and 0x55b9877.
/// Input is an initialized snapshot of the internal action prefix, not wire data.
/// Other variants continue elsewhere. The caller supplies the already resolved row.
pub fn dispatch_user(dex: &mut PerpDex, action: &[u8; 0x6c]) -> Option<UserReply> {
    let tag = u64::from_le_bytes(action[..8].try_into().unwrap()) ^ (1 << 63);
    if tag > 2 {
        return None;
    }
    let user = action[0x58..0x6c].try_into().unwrap();
    let value = action[8] != 0;
    let result = match tag {
        0 => set_user(dex, user, value),
        1 | 2 => set_flag(dex, user, tag == 2, value),
        _ => unreachable!(),
    };
    Some(match result {
        Ok(()) => UserReply::Applied,
        Err(error) => UserReply::Failed(error),
    })
}

fn set_flag(
    dex: &mut PerpDex,
    user: &[u8; 20],
    first: bool,
    value: bool,
) -> Result<(), ExchangeError> {
    if matches!(dex.kind, DexKind::Main) {
        return Err(ExchangeError::NotHip3);
    }
    let users = dex.users.as_mut().ok_or(ExchangeError::NotHip3)?;
    let flags = users
        .get_mut(user)
        .and_then(Option::as_mut)
        .ok_or(ExchangeError::Inactive)?;
    if first {
        flags.0 = value;
    } else {
        flags.1 = value;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use UserReply::*;

    fn row() -> PerpDex {
        PerpDex {
            head: [0; 111],
            kind: DexKind::Hip3(String::new()),
            pad390: [0; 15],
            users: Some(L1Map::new()),
        }
    }

    fn send(dex: &mut PerpDex, tag: u8, value: bool) -> UserReply {
        let mut action = [0; 0x6c];
        action[7] = 0x80;
        action[0] = tag;
        action[8] = value.into();
        action[0x6b] = 1;
        dispatch_user(dex, &action).unwrap()
    }

    #[test]
    fn dispatch_preserves_other_flag_and_retains_disabled_key() {
        let mut key = [0; 20];
        key[19] = 1;
        for count in [0, 65] {
            let mut dex = row();
            for n in 0..count {
                dex.users.as_mut().unwrap().insert([n; 20], None);
            }
            for tag in [1, 2] {
                assert!(matches!(
                    send(&mut dex, tag, true),
                    Failed(ExchangeError::Inactive)
                ));
            }
            for (tag, value, expected) in [
                (0, true, Some((false, false))),
                (1, true, Some((false, true))),
                (2, true, Some((true, true))),
                (1, false, Some((true, false))),
                (0, true, Some((true, false))),
                (2, false, Some((false, false))),
                (0, false, None),
            ] {
                assert!(matches!(send(&mut dex, tag, value), Applied));
                assert_eq!(dex.users.as_ref().unwrap().get(&key), Some(&expected));
            }
            assert!(matches!(
                send(&mut dex, 2, true),
                Failed(ExchangeError::Inactive)
            ));
            assert_eq!(dex.users.unwrap().len(), count as usize + 1);
        }
    }

    #[test]
    fn other_actions_fall_through_and_invalid_rows_fail() {
        let mut dex = row();
        for word in [0, 1, 2, 1u64 << 63 | 3, u64::MAX] {
            let mut action = [0; 0x6c];
            action[..8].copy_from_slice(&word.to_le_bytes());
            assert!(dispatch_user(&mut dex, &action).is_none());
        }
        for tag in 0..3 {
            let mut main = row();
            main.kind = DexKind::Main;
            dex.users = None;
            for invalid in [&mut main, &mut dex] {
                assert!(matches!(
                    send(invalid, tag, true),
                    Failed(ExchangeError::NotHip3)
                ));
            }
        }
    }

    #[test]
    fn cap_error_is_forwarded_but_reactivation_is_allowed() {
        let mut dex = row();
        for n in 0..10_000u32 {
            let mut key = [0; 20];
            key[..4].copy_from_slice(&n.to_be_bytes());
            dex.users.as_mut().unwrap().insert(key, None);
        }
        assert!(
            matches!(send(&mut dex, 0, true), Failed(ExchangeError::TooMany(s)) if s == "too many users")
        );
        dex.users.as_mut().unwrap().remove(&[0; 20]);
        for value in [true, false, true] {
            assert!(matches!(send(&mut dex, 0, value), Applied));
        }
        assert_eq!(dex.users.unwrap().len(), 10_000);
    }
}
