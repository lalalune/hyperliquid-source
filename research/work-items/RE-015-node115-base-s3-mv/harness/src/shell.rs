//! Base shell helpers for the s3 mv comparison; aws_profile and wait are black_box stand-ins.
use crate::curl::WaitSpec;
use anyhow::Result;
use std::hint::black_box;

#[inline(never)]
pub fn aws_profile() -> Option<String> {
    black_box(None)
}

#[inline(never)]
pub fn wait(spec: &WaitSpec) -> Result<()> {
    black_box(spec);
    black_box(Ok(()))
}

#[inline]
pub fn wait_retry(text: String, times: Option<&[f64]>) -> Result<()> {
    let spec = WaitSpec { text, mode: 2 };
    let request = &spec;
    crate::sleep_retry::sleep_retry(move || wait(request), "shell::wait_retry", times)
}

#[inline(never)]
pub fn s3_mv(src: &str, dst: &str) -> Result<()> {
    if aws_profile().is_none() {
        return Ok(());
    }
    wait_retry(join(&["aws", "s3", "mv", src, dst])?, None)
}

#[inline]
pub fn join(args: &[&str]) -> Result<String> {
    Ok(shlex::try_join(args.iter().copied())?)
}
