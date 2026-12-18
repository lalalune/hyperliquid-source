//! Compile-only model of the #115 startup command result boundary.
#![forbid(unsafe_code)]
use anyhow::Result;
use restore_words::Prepared;
use std::process::Command;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn read_output(spec: Prepared) -> Result<String> {
    let command = spec.command;
    let output = Command::new("/bin/sh")
        .args(["-c", &command])
        .output()
        .map_err(|error| anyhow::anyhow!("output error {command}: {error}"))?;
    #[cfg(early_error)]
    {
        if !output.status.success() {
            anyhow::bail!(
                "Shell::output() failed. cmd: \"{command}\". output: \"{:?}\"",
                &output
            );
        }
        Ok(std::str::from_utf8(&output.stdout)?.trim().to_string())
    }
    #[cfg(not(early_error))]
    if output.status.success() {
        Ok(std::str::from_utf8(&output.stdout)?.trim().to_string())
    } else {
        Err(anyhow::anyhow!(
            "Shell::output() failed. cmd: \"{command}\". output: \"{:?}\"",
            &output
        ))
    }
}

fn main() {
    std::hint::black_box(read_output as *const ());
}
