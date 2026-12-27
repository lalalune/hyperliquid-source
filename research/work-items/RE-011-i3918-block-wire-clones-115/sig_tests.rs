// Recording callbacks for in-memory tests only. They do not implement
// upstream serialization, reallocation or RPC behavior.
#[cfg(test)]
use tests::*;
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::ptr::NonNull;

    thread_local! { static SEEN:RefCell<Vec<u64>> = const {RefCell::new(Vec::new())}; }

    pub(super) fn human_impl(x: &Human, _: &mut Writer) -> R {
        assert_eq!(x.y_parity, x.v);
        SEEN.with_borrow_mut(|v| {
            v.extend([
                x.r.as_limbs()[0],
                x.s.as_limbs()[0],
                x.v.unwrap().as_limbs()[0],
            ])
        });
        Ok(())
    }
    pub(super) fn wide_impl(t: &mut Tuple, x: &U256) -> R {
        assert_eq!(t.len, 3);
        assert_eq!(t.buf.is_some(), t.se.mode == 2);
        SEEN.with_borrow_mut(|v| v.push(x.as_limbs()[0]));
        if x.is_zero() {
            return Err(Error::Syntax("stop".into()));
        }
        Ok(())
    }
    pub(super) fn narrow_impl(_: &mut Tuple, x: &U64) -> R {
        SEEN.with_borrow_mut(|v| v.push(x.as_limbs()[0]));
        Ok(())
    }
    pub(super) fn finish_impl(t: Tuple) -> R {
        assert_eq!(t.len, 3);
        SEEN.with_borrow_mut(|v| v.push(77));
        Ok(())
    }
    pub(super) fn grow_impl(
        cap: usize,
        ptr: NonNull<u8>,
        new: usize,
        align: usize,
        width: usize,
    ) -> Growth {
        assert_eq!((align, width), (1, 1));
        assert_eq!(new, if cap == 0 { 8 } else { 16 });
        // The scratch slice is already eight bytes. Reject exceeding it.
        Growth {
            err: u8::from(new > 8),
            ptr: std::mem::MaybeUninit::new(ptr),
            size: std::mem::MaybeUninit::new(new),
        }
    }
    pub(super) fn reserve_impl(_: &mut Output, _: usize, _: usize, _: usize, _: usize) {
        panic!("unexpected fallback")
    }
    fn run_case(
        human: bool,
        mode: u8,
        parity: bool,
        cap: usize,
        length: usize,
        first: u64,
    ) -> (R, Vec<u64>, Vec<u8>) {
        SEEN.with_borrow_mut(Vec::clear);
        let mut data = [0x55; 8];
        assert!(length <= cap && cap <= data.len());
        let mut out = Output {
            cap,
            ptr: NonNull::new(data.as_mut_ptr()).unwrap(),
            len: length,
        };
        let mut writer = Writer {
            out: &mut out,
            depth: 0,
            human,
            named: false,
            mode,
        };
        let sig = Sig {
            r: U256::from(first),
            s: U256::from(9),
            y_parity: parity,
        };
        // SAFETY: The eight-byte array remains live, exclusively borrowed,
        // and the test allocator only returns it for requests <= 8.
        let r = unsafe { signature(&sig, &mut writer) };
        (r, SEEN.with_borrow(Clone::clone), data[..out.len].to_vec())
    }

    #[test]
    fn parity_and_tuple_order() {
        for value in [false, true] {
            let (r, trace, data) = run_case(true, 0, value, 0, 0, 6);
            r.unwrap();
            assert_eq!(trace, [6, 9, value as u64]);
            assert!(data.is_empty());
            for mode in [0, 1, 2] {
                let (r, trace, data) = run_case(false, mode, value, 0, 0, 6);
                r.unwrap();
                assert_eq!(trace, [6, 9, value as u64, 77]);
                if mode == 2 {
                    assert!(data.is_empty())
                } else {
                    assert_eq!(data, [0x93]);
                }
            }
        }
    }

    #[test]
    fn full_and_spare_capacity_and_helper_failure() {
        let (r, trace, data) = run_case(false, 0, false, 8, 8, 6);
        assert!(matches!(r,Err(Error::InvalidValueWrite(
            rmp::encode::ValueWriteError::InvalidMarkerWrite(ref e))) if e.kind()==std::io::ErrorKind::OutOfMemory));
        assert!(trace.is_empty());
        assert_eq!(data, [0x55; 8]);
        let (r, trace, data) = run_case(false, 0, false, 8, 7, 0);
        assert!(matches!(r, Err(Error::Syntax(_))));
        assert_eq!(trace, [0]);
        assert_eq!(data, [0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x93]);
    }
}
