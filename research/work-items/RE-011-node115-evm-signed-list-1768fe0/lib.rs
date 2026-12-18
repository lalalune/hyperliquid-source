use evm_tx_wire::*;
use std::sync::OnceLock;
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub y_parity: bool,
}
pub struct Signed<T> {
    pub tx: T,
    pub signature: Signature,
    pub hash: OnceLock<[u8; 32]>,
}
pub struct SignedWire {
    pub signature: Signature,
    pub transaction: Wire,
}
pub enum Envelope {
    Legacy(Signed<TxLegacy>),
    Eip2930(Signed<TxEip2930>),
    Eip1559(Signed<TxEip1559>),
    Eip4844(Signed<TxEip4844>),
    Eip7702(Signed<TxEip7702>),
}

// The payload conversion models the result for an already hashed envelope.
// Cache filling inside the per-item callee is outside this comparison.
impl From<Envelope> for SignedWire {
    #[inline(never)]
    fn from(tx: Envelope) -> Self {
        match tx {
            Envelope::Legacy(s) => SignedWire {
                signature: s.signature,
                transaction: Wire::Legacy(s.tx.into()),
            },
            Envelope::Eip2930(s) => SignedWire {
                signature: s.signature,
                transaction: Wire::Eip2930(s.tx.into()),
            },
            Envelope::Eip1559(s) => SignedWire {
                signature: s.signature,
                transaction: Wire::Eip1559(s.tx.into()),
            },
            Envelope::Eip4844(s) => SignedWire {
                signature: s.signature,
                transaction: Wire::Eip4844(s.tx.into()),
            },
            Envelope::Eip7702(s) => SignedWire {
                signature: s.signature,
                transaction: Wire::Eip7702(s.tx.into()),
            },
        }
    }
}
#[inline(never)]
pub fn convert(t: Vec<Envelope>) -> Vec<SignedWire> {
    collect_items(t)
}

fn collect_items<S, D: From<S>>(t: Vec<S>) -> Vec<D> {
    t.into_iter().map(Into::into).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn list_strides_and_cache_words() {
        assert_eq!((size_of::<Envelope>(), align_of::<Envelope>()), (336, 16));
        assert_eq!(
            (size_of::<SignedWire>(), align_of::<SignedWire>()),
            (304, 16)
        );
        // Payloads follow a 16-byte prefix in Envelope. The state word is
        // the final u32 in the 36-byte OnceLock on this toolchain.
        assert_eq!(size_of::<OnceLock<[u8; 32]>>(), 36);
        assert_eq!(
            [
                offset_of!(Signed<TxLegacy>, hash),
                offset_of!(Signed<TxEip2930>, hash),
                offset_of!(Signed<TxEip1559>, hash),
                offset_of!(Signed<TxEip4844>, hash),
                offset_of!(Signed<TxEip7702>, hash),
            ]
            .map(|x| x + 16 + 32),
            [0x108, 0x118, 0x128, 0x148, 0x138]
        );
    }

    // Same allocation geometry with observable destructors and a fallible map.
    #[repr(C, align(16))]
    struct Src(usize, [u8; 328]);
    #[repr(C, align(16))]
    struct Dst(usize, [u8; 296]);
    thread_local! { static LOG: RefCell<Vec<(char,usize)>> = const {RefCell::new(Vec::new())}; }
    impl Drop for Src {
        fn drop(&mut self) {
            LOG.with_borrow_mut(|l| l.push(('s', self.0)));
        }
    }
    impl Drop for Dst {
        fn drop(&mut self) {
            LOG.with_borrow_mut(|l| l.push(('d', self.0)));
        }
    }
    impl From<Src> for Dst {
        fn from(s: Src) -> Self {
            assert_ne!(s.0, usize::MAX);
            Self(s.0, [0; 296])
        }
    }

    #[test]
    fn capacity_rounding_and_order() {
        for n in [0, 1, 9, 10, 19, 20] {
            let mut input = Vec::with_capacity(n);
            input.extend((0..n).map(|i| Src(i, [0; 328])));
            let out: Vec<Dst> = collect_items(input);
            assert_eq!(out.capacity(), n * 336 / 304);
            assert!(out.iter().map(|d| d.0).eq(0..n));
        }
    }
    #[test]
    fn unwind_drops_completed_prefix_and_remaining_input_once() {
        for fail in 0..4 {
            LOG.with_borrow_mut(Vec::clear);
            let input = (0..4)
                .map(|i| Src(if i == fail { usize::MAX } else { i }, [0; 328]))
                .collect();
            assert!(std::panic::catch_unwind(|| collect_items::<_, Dst>(input)).is_err());
            let expected: Vec<_> = (0..fail)
                .map(|i| ('s', i))
                .chain([('s', usize::MAX)])
                .chain((0..fail).map(|i| ('d', i)))
                .chain((fail + 1..4).map(|i| ('s', i)))
                .collect();
            LOG.with_borrow(|l| assert_eq!(*l, expected));
        }
    }
}
