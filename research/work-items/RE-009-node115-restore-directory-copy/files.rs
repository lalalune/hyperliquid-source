#![forbid(unsafe_code)]
//! Offline projection of the #115 copy runner through statement construction.
//! Paths and statements are diagnostic data only. Never evaluate the result.
use anyhow::Result;
use std::{borrow::Cow, path::Path};

#[inline(never)]
pub fn is_dir(path: &str) -> bool {
    Path::new(path).is_dir()
}

#[derive(Debug, PartialEq)]
pub struct Prepared {
    pub command: String,
    pub capture: Option<bool>,
}

impl Prepared {
    #[inline]
    pub fn from_words(args: &[&str]) -> Result<Self> {
        let command = shlex::try_join(args.iter().copied().filter(|s| !s.trim().is_empty()))?;
        Ok(Self {
            command,
            capture: None,
        })
    }

    /// The caller supplies the resolved output path. The node constructs it
    /// before checking for an existing redirection, even in discard mode.
    #[inline(never)]
    pub fn statement<'a>(&'a self, output: &str) -> Result<Cow<'a, str>> {
        let cmd = &self.command;
        if cmd.contains("2>&1") {
            return Ok(Cow::Borrowed(cmd));
        }
        if cmd.starts_with('(') || cmd.ends_with(')') {
            anyhow::bail!("invalid cmd: {cmd}")
        }
        Ok(Cow::Owned(if self.capture == Some(false) {
            format!("({cmd}) > /dev/null 2>&1")
        } else {
            format!("({cmd}) > {output} 2>&1 && rm {output}")
        }))
    }
}

/// `ensure` prepares the parent of the given path. On two failures the
/// runner rechecks the original parent and propagates that final error.
pub fn output_path(
    home: &str,
    name: &str,
    mut ensure: impl FnMut(&str) -> Result<()>,
) -> Result<String> {
    let preferred = format!("{home}/tmp/shell_rs_out/{name}");
    let mut chosen = preferred;
    if ensure(&chosen).is_err() {
        let fallback = format!("/tmp/{chosen}");
        if ensure(&fallback).is_ok() {
            chosen = fallback;
        }
    }
    ensure(&chosen)?;
    Ok(chosen)
}
