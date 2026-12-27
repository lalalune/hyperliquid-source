//! Supply decoded output at the command boundary. This fixture never spawns a process.
#![forbid(unsafe_code)]
use std::cell::RefCell;
use std::path::Path;

thread_local! {
    static EXPECTED: RefCell<Option<(String, anyhow::Result<String>)>> = const { RefCell::new(None) };
}

pub fn supply(command: String, text: anyhow::Result<String>) {
    EXPECTED.with_borrow_mut(|slot| assert!(slot.replace((command, text)).is_none()));
}

#[derive(PartialEq, Debug)]
pub enum Output {
    Discard,
    Append,
    Capture,
}

pub struct Prepared {
    pub command: String,
    pub capture: Output,
}

impl Prepared {
    pub fn new(command: Result<String, shlex::QuoteError>) -> anyhow::Result<Self> {
        Ok(Self {
            command: command?,
            capture: Output::Capture,
        })
    }

    #[inline(never)]
    pub fn output(self) -> anyhow::Result<String> {
        let (command, output) = EXPECTED.take().expect("unsupplied output");
        assert_eq!(self.command, command);
        assert_eq!(self.capture, Output::Capture);
        output
    }
}

#[inline(never)]
pub fn is_dir(path: &str) -> bool {
    Path::new(path).is_dir()
}
