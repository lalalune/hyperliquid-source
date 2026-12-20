// Append one byte in either of the two observed buffer states.
// Kept in this private module so every prepared buffer comes from new().
mod ready {
    use super::{Liner, NaiveDateTime};

    pub(super) struct Line<'a> {
        bytes: &'a mut Vec<u8>,
        base: *mut u8,
    }

    impl<'a> Line<'a> {
        #[inline]
        pub(super) fn new(bytes: &'a mut Vec<u8>) -> Self {
            let base = bytes.as_mut_ptr();
            Self { bytes, base }
        }
    }

    impl Liner {
        pub(super) fn emit(&mut self, now: NaiveDateTime, line: Line<'_>) {
            let Line { bytes, base } = line;
            let len = bytes.len();
            let (ptr, index) = if bytes.capacity() == len {
                std::hint::cold_path();
                bytes.reserve(1);
                let index = bytes.len();
                (bytes.as_mut_ptr(), index)
            } else {
                (base, len)
            };
            // SAFETY: new() takes an exclusive borrow and the vector is untouched
            // until here. With spare capacity the original pointer is valid.
            // Growth preserves len and we obtain a fresh pointer afterwards.
            // In both cases index == len < capacity. Initialize the one new byte
            // before extending the initialized prefix. u8 has no drop glue.
            unsafe {
                ptr.add(index).write(b'\n');
                bytes.set_len(len + 1);
            }
            self.line(now, bytes);
        }
    }
}

#[inline(never)]
pub fn put<T: Serialize>(liner: &mut Liner, now: &NaiveDateTime, record: &T) {
    let _ = serde_json::to_vec(record).map(|mut bytes| {
        let when = *now;
        liner.emit(when, ready::Line::new(&mut bytes));
    });
}
