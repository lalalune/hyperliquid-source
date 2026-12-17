// Appended to the licensed Error definition and methods in the probe's build directory.
#[repr(C)]
pub struct Envelope {
    prefix: [u64; 7],
    detail: Error,
}

#[no_mangle]
#[inline(never)]
pub fn borrow_detail(value: &Envelope) -> &dyn error::Error {
    &value.detail
}

fn main() {
    let value = Envelope {
        prefix: [0; 7],
        detail: Error {
            message: String::from("test"),
        },
    };
    std::hint::black_box(borrow_detail(std::hint::black_box(&value)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(deprecated)]
    fn borrowed_description() {
        assert_eq!(std::mem::size_of::<Error>(), 24);
        assert_eq!(std::mem::align_of::<Error>(), 8);
        assert_eq!(std::mem::offset_of!(Envelope, detail), 56);
        for sample in ["", "message", "a\0b", "雪"] {
            let value = Envelope {
                prefix: [0; 7],
                detail: Error {
                    message: String::from(sample),
                },
            };
            let e = borrow_detail(&value);
            assert_eq!(e.description(), sample);
            assert_eq!(e.description().as_ptr(), value.detail.message.as_ptr());
            assert_eq!(e.to_string(), sample);
            assert!(e.source().is_none());
        }
    }
}
