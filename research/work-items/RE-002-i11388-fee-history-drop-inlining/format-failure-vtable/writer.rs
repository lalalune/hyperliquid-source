use std::fmt::{Error, Result, Write};

#[repr(C)]
pub struct Sink<'a>(&'a mut dyn Write);

#[no_mangle]
pub fn report(_: &Error, sink: &mut Sink<'_>) -> Result {
    sink.0.write_str("Error")
}

#[test]
fn debug_contract() {
    let mut message = String::from("prefix");
    report(&Error, &mut Sink(&mut message)).unwrap();
    assert_eq!(message, format!("prefix{Error:?}"));
    struct Reject;
    impl Write for Reject {
        fn write_str(&mut self, s: &str) -> Result {
            assert_eq!(s, format!("{Error:?}"));
            Err(Error)
        }
    }
    assert_eq!(report(&Error, &mut Sink(&mut Reject)), Err(Error));
}
