//! Node 115 spot ID admission. Table and Entry are partial ABI views.
//! Invariant for the private fields: at nonzero length the entry pointer
//! names live immutable rows. The index and seeds belong to that table.
//! Only the final key is interpreted. The opaque words can include padding.
//! Multi-entry lookup uses three external Rust ABI boundaries.
#![crate_type = "lib"]
#[repr(C)]
pub struct Entry<const WORDS: usize> {
    data: [core::mem::MaybeUninit<u64>; WORDS],
    key: u64,
}
#[repr(C)]
pub struct Table<const WORDS: usize> {
    capacity: usize,
    entries: core::ptr::NonNull<Entry<WORDS>>,
    len: usize,
    index: [u64; 4],
    seeds: [u64; 2],
}
impl<const N: usize> Table<N> {
    #[inline(always)]
    fn contains_key(&self, id: &u64) -> bool {
        match self.len {
            0 => false,
            1 => unsafe { *id == self.entries.as_ref().key },
            _ => unsafe {
                let hash = hash_id(self.seeds[0], self.seeds[1], *id);
                let core = self as *const Self as *const ();
                if N == 19 {
                    probe_outcome(core, hash, id).is_some()
                } else {
                    probe_question(core, hash, id).is_some()
                }
            },
        }
    }
}
#[cfg(not(test))]
extern "Rust" {
    fn hash_id(a: u64, b: u64, key: u64) -> usize;
    fn probe_outcome(core: *const (), hash: usize, key: &u64) -> Option<usize>;
    fn probe_question(core: *const (), hash: usize, key: &u64) -> Option<usize>;
}
pub type Outcomes = Table<19>;
pub type Questions = Table<14>;
#[repr(C)]
pub struct Market {
    pub prefix: [u64; 18],
    pub outcomes: Outcomes,
    pub questions: Questions,
}
#[repr(C)]
pub struct Spot {
    pub prefix: [u64; 9],
    pub market: Market,
}

#[repr(C)]
pub struct Book {
    pub spot: Spot,
    pub pad: [u64; 9],
    pub limit: u64,
}
// Project just the observed variants. Last models the niche used for Ok.
#[repr(u16)]
pub enum Error {
    MissingOutcome = 252,
    MissingQuestion = 253,
    LiveQuestion = 255,
    Last = 417,
    Other([u64; 13]) = 0,
}
#[cfg(not(test))]
extern "Rust" {
    fn discard(error: &mut Error);
}
impl Drop for Error {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { discard(self) }
    }
}
pub type Admission = Result<u64, Error>;
macro_rules! lookup {
    ($name:ident, $ty:ty, $($field:ident).+, $err:ident) => {
        #[no_mangle]
        pub fn $name(id: u64, state: &$ty) -> Admission {
            // The key passed by reference is a temporary copy.
            if state.$($field).+.contains_key(&{ id }) {
                Ok(id)
            } else {
                Err(Error::$err)
            }
        }
    };
}
lookup!(outcome, Market, outcomes, MissingOutcome);
lookup!(question, Market, questions, MissingQuestion);
lookup!(spot_outcome, Spot, market.outcomes, MissingOutcome);
lookup!(spot_question, Spot, market.questions, MissingQuestion);

#[no_mangle]
pub fn settled(id: u64, state: &Book) -> Admission {
    if id >= state.limit {
        return Err(Error::MissingQuestion);
    }
    if spot_question(id, &state.spot).is_ok() {
        Err(Error::LiveQuestion)
    } else {
        Ok(id)
    }
}

// Test doubles exercise only the boundary. They do not reproduce the hash or probe.
#[cfg(test)]
unsafe fn hash_id(a: u64, b: u64, key: u64) -> usize {
    assert_eq!((a, b), (51, 52));
    key as usize
}
#[cfg(test)]
unsafe fn probe_outcome(core: *const (), hash: usize, key: &u64) -> Option<usize> {
    assert_eq!(hash, *key as usize);
    assert_eq!((*(core as *const Outcomes)).len, 2);
    (*key == 0).then_some(1)
}
#[cfg(test)]
unsafe fn probe_question(core: *const (), hash: usize, key: &u64) -> Option<usize> {
    assert_eq!(hash, *key as usize);
    assert_eq!((*(core as *const Questions)).len, 2);
    (*key == u64::MAX).then_some(0)
}
#[cfg(test)]
static CLEANUPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
unsafe fn discard(error: &mut Error) {
    if matches!(error, Error::MissingQuestion) {
        CLEANUPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}
#[test]
fn membership() {
    use core::mem::{offset_of, size_of};
    assert_eq!(size_of::<Admission>(), 112);
    assert_eq!(offset_of!(Market, outcomes), 144);
    assert_eq!(offset_of!(Market, questions), 216);
    assert_eq!(offset_of!(Spot, market), 72);
    assert_eq!(offset_of!(Entry<19>, key), 152);
    assert_eq!(offset_of!(Entry<14>, key), 112);
    fn table<const N: usize>(rows: &mut [Entry<N>; 2]) -> Table<N> {
        Table {
            capacity: 2,
            entries: core::ptr::NonNull::from(&mut rows[0]),
            len: 0,
            index: [0; 4],
            seeds: [51, 52],
        }
    }
    let mut o = [
        Entry {
            data: [core::mem::MaybeUninit::uninit(); 19],
            key: u64::MAX,
        },
        Entry {
            data: [core::mem::MaybeUninit::uninit(); 19],
            key: 0,
        },
    ];
    let mut q = [
        Entry {
            data: [core::mem::MaybeUninit::uninit(); 14],
            key: 0,
        },
        Entry {
            data: [core::mem::MaybeUninit::uninit(); 14],
            key: u64::MAX,
        },
    ];
    let mut spot = Spot {
        prefix: [0; 9],
        market: Market {
            prefix: [0; 18],
            outcomes: table(&mut o),
            questions: table(&mut q),
        },
    };
    for n in 0..=2 {
        spot.market.outcomes.len = n;
        spot.market.questions.len = n;
        for id in [0, 1, u64::MAX] {
            for result in [outcome(id, &spot.market), spot_outcome(id, &spot)] {
                if (n == 1 && id == u64::MAX) || (n == 2 && id == 0) {
                    assert!(matches!(result,Ok(k) if k==id));
                } else {
                    assert!(matches!(result, Err(Error::MissingOutcome)));
                }
            }
            for result in [question(id, &spot.market), spot_question(id, &spot)] {
                if (n == 1 && id == 0) || (n == 2 && id == u64::MAX) {
                    assert!(matches!(result,Ok(k) if k==id));
                } else {
                    assert!(matches!(result, Err(Error::MissingQuestion)));
                }
            }
        }
    }

    use std::sync::atomic::Ordering::Relaxed;
    assert_eq!(offset_of!(Book, limit), 0x1b0);
    let mut state = Book {
        spot,
        pad: [0; 9],
        limit: 0,
    };
    for limit in [0, 1, 2, u64::MAX] {
        state.limit = limit;
        for n in 0..=2 {
            state.spot.market.questions.len = n;
            for id in [0, 1, 2, u64::MAX - 1, u64::MAX] {
                CLEANUPS.store(0, Relaxed);
                let result = settled(id, &state);
                let expected_cleanup = if id >= limit {
                    assert!(matches!(result, Err(Error::MissingQuestion)));
                    0
                } else if n == 1 && id == 0 {
                    assert!(matches!(result, Err(Error::LiveQuestion)));
                    0
                } else {
                    assert!(matches!(result,Ok(k) if k==id));
                    1
                };
                assert_eq!(CLEANUPS.load(Relaxed), expected_cleanup);
                drop(result);
            }
        }
    }
}
