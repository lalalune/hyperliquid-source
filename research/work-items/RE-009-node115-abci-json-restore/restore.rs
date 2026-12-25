use serde::Deserialize;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
pub struct AbciStateDe {
    pub exchange: Box<Exchange>,
}
#[derive(Deserialize)]
#[repr(u32)]
enum Mode {
    A,
    B,
}
#[repr(C)]
#[derive(Deserialize)]
pub struct Exchange {
    mode: Mode,
    #[serde(skip)]
    cleanup: Option<fn(&mut Exchange)>,
    values: [u64; 4],
    rest: [[u64; 32]; 32],
    more: [[u64; 32]; 7],
    tail: [u64; 15],
}

impl Drop for Exchange {
    #[inline(never)]
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup {
            cleanup(self)
        }
    }
}
#[no_mangle]
pub fn restore(input: &str) -> serde_json::Result<AbciStateDe> {
    serde_json::from_str(input)
}
fn main() {
    let _ = std::hint::black_box(restore(std::hint::black_box("")));
}

#[no_mangle]
pub fn ignore(input: &str) -> serde_json::Result<serde::de::IgnoredAny> {
    serde_json::from_str(input)
}
// Exchange is a layout witness. Its fields do not specify the private schema.
#[cfg(test)]
mod tests {
    use super::*;
    fn value() -> String {
        let row = vec![0; 32];
        serde_json::json!({"mode":"A","values":vec![0;4],"rest":vec![&row;32],
            "more":vec![&row;7],"tail":vec![0;15]})
        .to_string()
    }
    #[test]
    fn map_and_sequence() {
        assert_eq!(std::mem::size_of::<Exchange>(), 0x27a8);
        let v = value();
        assert!(restore(&format!(r#"{{"extra":[{{}}],"exchange":{v}}}"#)).is_ok());
        assert!(restore(&format!("[{v}]")).is_ok());
        for bad in [
            "{}".into(),
            "[]".into(),
            format!("[{v},0]"),
            format!(r#"{{"exchange":{v},"exchange":null}}"#),
            r#"{"exchange":null}"#.into(),
        ] {
            assert!(restore(&bad).is_err());
        }
    }
    #[test]
    fn trailing_ascii() {
        let mut input = format!("[{}]", value());
        for byte in 0..=127u8 {
            input.push(byte.into());
            let result = restore(&input);
            assert_eq!(result.is_ok(), matches!(byte, 9 | 10 | 13 | 32));
            if let Err(e) = result {
                assert!(e.to_string().starts_with("trailing characters"))
            }
            input.pop();
        }
        assert!(restore(&format!("{input} \t\r\n")).is_ok());
        assert!(restore(&format!("{input}\u{a0}")).is_err());
    }
}
