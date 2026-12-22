use engine::*;
#[unsafe(no_mangle)]
pub fn storage_ref(s: &State, who: &Addr, key: &Word) -> Result<Word, std::convert::Infallible> {
    if account(&s.1, who).is_none() {
        return Ok(Word::default());
    }
    Ok(slot(&s.2, who, key).unwrap_or_default())
}

#[unsafe(no_mangle)]
pub fn storage(s: &State, who: Addr, key: Word) -> [u64; 4] {
    storage_ref(s, &who, &key).unwrap().0
}
#[unsafe(no_mangle)]
pub fn zero(s: &State, who: Addr) -> [u64; 4] {
    storage_ref(s, &who, &Word::default()).unwrap().0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    static READS: AtomicUsize = AtomicUsize::new(0);
    const WHO: Addr = [0x55; 20];
    const KEY: [u64; 4] = [0, 1, u64::MAX, 1 << 63];

    fn result<T>(tag: u64, payload: T) -> Result<Option<T>, DbError> {
        match tag {
            0 => Ok(None),
            1 => Ok(Some(payload)),
            2 => Err(DbError::Empty(0)),
            3 => Err(DbError::Missing(u64::MAX)),
            4 => Err(DbError::Other(anyhow::Error::msg("synthetic"))),
            5 => Err(DbError::Backend(String::new())),
            6 => Err(DbError::Backend("error".into())),
            7 => Err(DbError::Decode(Vec::new())),
            8 => Err(DbError::Decode(vec![1])),
            _ => unreachable!(),
        }
    }
    #[unsafe(export_name = "read_account")]
    fn account_test(t: &[u64; 578], who: &Addr) -> Result<Option<Account>, DbError> {
        assert_eq!(*who, WHO);
        result(
            t[0],
            Account {
                nonce: u64::MAX,
                balance: Word::default(),
                hash: [0; 32],
            },
        )
    }
    #[unsafe(export_name = "read_slot")]
    fn slot_test(t: &[u64; 2], k: &SlotKey) -> Result<Option<Word>, DbError> {
        READS.fetch_add(1, Relaxed);
        assert_eq!(k.address, WHO);
        assert!(k.slot.0 == KEY || k.slot.0 == [0; 4]);
        result(t[0], Word(k.slot.0.map(|x| !x)))
    }
    #[test]
    fn lookup_matrix() {
        let mut state = State([0; 4], [0; 578], [0; 2]);
        for a in 0..9 {
            for b in 0..9 {
                state.1[0] = a;
                state.2[0] = b;
                let expected = if a == 1 && b == 1 {
                    KEY.map(|x| !x)
                } else {
                    [0; 4]
                };
                assert_eq!(storage_ref(&state, &WHO, &Word(KEY)).unwrap().0, expected);
                assert_eq!(storage(&state, WHO, Word(KEY)), expected);
                assert_eq!(
                    zero(&state, WHO),
                    if a == 1 && b == 1 {
                        [u64::MAX; 4]
                    } else {
                        [0; 4]
                    }
                );
                assert_eq!(READS.swap(0, Relaxed), 3 * usize::from(a == 1));
            }
        }
    }
}
