#![forbid(unsafe_code)]
//! The runner records the #115 plan without executing it. The clock,
//! random input and temporary directory are supplied by the fixture.
use anyhow::Result;
use std::sync::{Mutex, OnceLock};
pub static FIXTURE: OnceLock<String> = OnceLock::new();
static PENDING: Mutex<Option<String>> = Mutex::new(None);

#[inline(never)]
pub fn is_dir(path: &str) -> bool {
    std::path::Path::new(path).is_dir()
}

#[inline(never)]
pub fn unique() -> String {
    let stamp = std::hint::black_box("12 34");
    let random = std::hint::black_box(u32::MAX);
    format!("{stamp}_{random}").replace(' ', "_")
}

#[inline(never)]
pub fn temp(name: &str) -> String {
    let home = FIXTURE.get().unwrap();
    format!("{home}/tmp/{name}")
}

pub struct Plan {
    pub command: String,
    pub capture: Option<bool>,
}
impl Plan {
    #[inline]
    pub fn from_words(words: &[&str], capture: Option<bool>) -> Result<Self> {
        let command = shlex::try_join(words.iter().copied().filter(|s| !s.trim().is_empty()))?;
        Ok(Self { command, capture })
    }
}
#[inline(never)]
pub fn run(plan: &Plan) -> Result<()> {
    assert_eq!(plan.capture, Some(false));
    assert!(
        PENDING
            .lock()
            .unwrap()
            .replace(plan.command.clone())
            .is_none()
    );
    Ok(())
}
pub fn take_plan() -> Option<String> {
    PENDING.lock().unwrap().take()
}
