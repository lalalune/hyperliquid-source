//! Layout based on the registered MIT open-order row model in RE-004.
use std::sync::LazyLock;
pub type Class = u8;
#[repr(C)]
pub struct Time {
    date: std::num::NonZeroI32,
    seconds: u32,
    nanos: u32,
}
#[allow(dead_code)]
pub struct Account {
    before: [u64; 4],
    time: Time,
    choice: Option<bool>,
    byte: bool,
    pub class: Class,
    count: u64,
    after: u64,
}
impl Default for Account {
    fn default() -> Self {
        Self {
            before: [0; 4],
            time: Time {
                date: std::num::NonZeroI32::new((1970 << 13) | (1 << 4) | 10).unwrap(),
                seconds: 0,
                nanos: 0,
            },
            choice: None,
            byte: false,
            class: 0,
            count: 0,
            after: 0,
        }
    }
}
pub static DEFAULT: LazyLock<Account> = LazyLock::new(Account::default);
