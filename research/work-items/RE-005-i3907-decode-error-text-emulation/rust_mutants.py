#!/usr/bin/env python3
"""Rust-side mutation controls; the runner is rust_mutants.py of the gossip-response packet."""
import pathlib
import runpy
import sys

RUNNER = pathlib.Path(__file__).resolve().parents[1] / "RE-005-i3907-gossip-response-decode-emulation/rust_mutants.py"
TEST = ("bincode-fork", "decode_error_text_115")
ERR = "bincode-fork/src/error.rs"
MUTANTS = (
    (ERR, "Display keeps the caller's options", TEST, "impl fmt::Display for DecodeError {\n    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n        write!(f, \"{self:?}\")",
     "impl fmt::Display for DecodeError {\n    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n        fmt::Debug::fmt(self, f)"),
    (ERR, "found printed before allowed", TEST, "        allowed: &'static AllowedEnumVariants,\n        found: u32,\n", "        found: u32,\n        allowed: &'static AllowedEnumVariants,\n"),
    (ERR, "max printed before min", TEST, "Range { min: u32, max: u32 },", "Range { max: u32, min: u32 },"),
    (ERR, "found printed before required", TEST, "ArrayLengthMismatch { required: usize, found: usize },", "ArrayLengthMismatch { found: usize, required: usize },"),
    (ERR, "nanos printed before secs", TEST, "InvalidDuration { secs: u64, nanos: u32 },", "InvalidDuration { nanos: u32, secs: u64 },"),
    (ERR, "additional printed before the I/O error", TEST, "    Io {\n        inner: std::io::Error,\n        additional: usize,\n    },\n    /// Tag 16", "    Io {\n        additional: usize,\n        inner: std::io::Error,\n    },\n    /// Tag 16"),
    (ERR, "integer type 5 is U128", TEST, "5 => Some(Self::Usize),", "5 => Some(Self::U128),"),
)

if __name__ == "__main__":
    sys.exit(runpy.run_path(str(RUNNER))["main"](MUTANTS))
