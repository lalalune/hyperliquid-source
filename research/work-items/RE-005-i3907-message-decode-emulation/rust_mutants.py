#!/usr/bin/env python3
"""Rust-side mutation controls; the runner is rust_mutants.py of the gossip-response packet."""
import pathlib
import runpy
import sys

RUNNER = pathlib.Path(__file__).resolve().parents[1] / "RE-005-i3907-gossip-response-decode-emulation/rust_mutants.py"
DE, FW, HB = "bincode-fork/src/de.rs", "bincode-fork/src/forward.rs", "bincode-fork/src/de/heartbeat.rs"
TEST = ("bincode-fork", "message_emulation_115")
MUTANTS = (
    (FW, "variant number read as one octet", TEST, "let body = match d.read_u32()? {", "let body = match u32::from(d.read_u8()?) {"),
    (FW, "numbers claimed as one array", TEST, "    let mut words = [0; N];\n", "    let mut words = [0; N];\n    if true {\n        return Decode::decode(d);\n    }\n"),
    (FW, "type named Message", TEST, "type_name: \"Msg\"", "type_name: \"Message\""),
    (FW, "first number of the pair read as u64", TEST, "                d.read_u32()?,\n                d.read_u64()?,\n            ),\n            found",
     "                d.read_u64()? as u32,\n                d.read_u64()?,\n            ),\n            found"),
    (FW, "third heartbeat number unsigned", TEST, "signed_80: d.read_i64()?", "signed_80: d.read_u64()? as i64"),
    (FW, "snapshot address set read as a bare vector", TEST, "addresses: decode_option(d, heartbeat::SET)?", "addresses: Some(Decode::decode(d)?)"),
    (HB, "stakes named differently", TEST, "validator_stakes::ValidatorStakes>", "validator_stakes::Stakes>"),
    (DE, "timed votes charged 96 bytes", TEST, "votes: decode_elements(decoder, 104)?", "votes: decode_elements(decoder, 96)?"),
    (DE, "votes charged 88 bytes", TEST, "let votes = decode_elements(decoder, 96)?;", "let votes = decode_elements(decoder, 88)?;"),
)

if __name__ == "__main__":
    sys.exit(runpy.run_path(str(RUNNER))["main"](MUTANTS))
