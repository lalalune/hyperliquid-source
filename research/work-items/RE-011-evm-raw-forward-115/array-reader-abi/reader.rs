//! Standalone ownership and ABI probe. Only the synthetic tests link syntax.
use std::mem::ManuallyDrop;
#[repr(C)]
pub struct Reader<'a> {
    scratch: [usize; 3],
    input: &'a [u8],
    at: usize,
}
#[repr(u64)]
pub enum Code {
    Message(Box<str>),
    Io(std::io::Error),
    Eof = 5,
    Invalid = 13,
    Range = 14,
}
extern "Rust" {
    fn syntax(code: &mut ManuallyDrop<Code>, line: usize, column: usize) -> usize;
}
#[inline(never)]
fn position(input: &[u8], end: usize) -> (usize, usize) {
    let prefix = &input[..end];
    let start = prefix.iter().rposition(|&c| c == 10).map_or(0, |i| i + 1);
    (
        prefix[..start].iter().filter(|&&c| c == 10).count() + 1,
        end - start,
    )
}
/// # Safety
/// Transfer a live code exactly once. Neither exit leaves the slot usable.
#[no_mangle]
pub unsafe fn current(r: &Reader, c: &mut ManuallyDrop<Code>) -> usize {
    let guard = Guard(c);
    let end = r.at;
    let (line, column) = position(r.input, end);
    std::mem::forget(guard);
    unsafe { syntax(c, line, column) }
}
/// # Safety
/// Transfer a live code exactly once. Neither exit leaves the slot usable.
#[no_mangle]
pub unsafe fn peek(r: &Reader, c: &mut ManuallyDrop<Code>) -> usize {
    let guard = Guard(c);
    let end = r.at + 1;
    let (line, column) = position(r.input, r.input.len().min(end));
    std::mem::forget(guard);
    unsafe { syntax(c, line, column) }
}
struct Guard<'a>(&'a mut ManuallyDrop<Code>);
impl Drop for Guard<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(self.0) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    static TRANSFERS: AtomicUsize = AtomicUsize::new(0);

    #[derive(Debug)]
    struct Witness;
    impl std::fmt::Display for Witness {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("witness")
        }
    }
    impl std::error::Error for Witness {}
    impl Drop for Witness {
        fn drop(&mut self) {
            DROPS.fetch_add(1, SeqCst);
        }
    }

    #[export_name = "syntax"]
    unsafe fn receive(c: &mut ManuallyDrop<Code>, line: usize, col: usize) -> usize {
        TRANSFERS.fetch_add(1, SeqCst);
        drop(unsafe { ManuallyDrop::take(c) });
        line * 256 + col
    }

    #[test]
    fn transfer_or_release() {
        assert_eq!(std::mem::size_of::<Code>(), 24);
        let input = b"a\n\xc3\xa9";
        let mut calls = 0;
        let mut drops = 0;
        for at in [0, 1, 2, 3, 4, 5, usize::MAX] {
            let reader = Reader {
                scratch: [0; 3],
                input,
                at,
            };
            for advance in [false, true] {
                let result = std::panic::catch_unwind(|| {
                    let mut c = ManuallyDrop::new(Code::Io(std::io::Error::other(Witness)));
                    unsafe {
                        if advance {
                            peek(&reader, &mut c)
                        } else {
                            current(&reader, &mut c)
                        }
                    }
                });
                let end = if advance {
                    at.checked_add(1).map(|v| v.min(4))
                } else {
                    Some(at)
                };
                let expected = end.and_then(|i| [256, 257, 512, 513, 514].get(i).copied());
                assert_eq!(result.ok(), expected);
                calls += usize::from(expected.is_some());
                drops += 1;
                assert_eq!(TRANSFERS.load(SeqCst), calls);
                assert_eq!(DROPS.load(SeqCst), drops);
            }
        }
        assert_eq!((calls, drops), (11, 14));
    }
}
