//! Offline adapters for the two helper boundaries outside the publishing path.
//! Render arguments but never execute the result.
use anyhow::Result;
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Mutex,
};

/// Use synthetic timestamp and sequence inputs in place of the node clock and random source.
#[inline(never)]
pub fn unique() -> String {
    static SEQUENCE: AtomicU32 = AtomicU32::new(0);
    let stamp = "fixture 115";
    let word = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("{stamp}_{word}").replace(' ', "_")
}

#[derive(Debug, PartialEq, Clone)]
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

    #[inline(always)]
    pub fn copy(command: Result<String, shlex::QuoteError>) -> Result<Self> {
        let mut plan = Self { command: String::new(), capture: None };
        plan.command = command?;
        Ok(plan)
    }

    #[inline(always)]
    pub fn dispatch(self) -> Result<()> {
        run(&self)
    }
}

pub static RECORDED: Mutex<Vec<Plan>> = Mutex::new(Vec::new());

#[inline(never)]
pub fn run(plan: &Plan) -> Result<()> {
    RECORDED.lock().unwrap().push(plan.clone());
    Ok(())
}
