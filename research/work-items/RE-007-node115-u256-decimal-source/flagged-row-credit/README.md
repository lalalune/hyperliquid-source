# RE-004 #3908 flagged credits after weighted row publication

Assets, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 440ee96ffbb1aede7507657cac83669ffecafd4c ended at scale_row.
Independent MIT Rust in src/node115-u256-decimal-scale/src/lib.rs now
applies the conditional credit via ScaledRow::credit. No dependency change.

## Evidence

Change types: non-ui

Proof of change: [Static export and results](offline.log) include complete
hot cuts from adjusted-field store through credit store at image VAs
[2c73885,2c738de), [54882ba,5488313), [548b3fa,548b453) and 37-byte
cold paths at 2c73bd1, 54885f3 and 548b733. FDEs from readelf -wf.
Text offsets subtract 0x1000. Following the sibling metadata-weighted-rows
packet, RBX or R12 holds the adjusted value. R14B zero bypasses both
map calls. Otherwise EDX reloads the key, the second call returns the
slot and unsigned carry invokes [64e4ea8] with EDI zero and RSI 6487460.
The two RELATIVE entries identify 4524e40 and the path at 435910.
The 24 bytes at file offset 6485460 imply a source location in
l1/src/qtys/mod.rs at 835 column 1. On return the repeated addition
and CMOVB select all ones before the shared write. Exact MAX does
not invoke the hook. The boolean models continuation only.

Test results: Python wide arithmetic against both Rust builds covers
all flag bytes, signed boundary, exact maximum, carry, zero, and
binary64 rounding. 7680/7680 per build. Replacing saturation with wrap
changes 2040 outputs and using raw amount changes 3060. Interrupting
the callback leaves the old slot intact. Five crate tests passed.
Baseline make doctor passed. make verify failed on packet digest
src/node115-agent-erase-state/nonce.rs and make catalogue-check on
overlapping target windows before edits.

Runtime logs: [offline.log](offline.log). Only reconstructed Rust ran.

## Reproduce

Repo root, Python 3.12, Capstone 5.0.7, GNU binutils 2.42, rustc 1.95.0.

```sh
p=research/work-items/RE-007-node115-u256-decimal-source/flagged-row-credit
python3 "$p/replay.py" | diff -u "$p/offline.log" -
cargo test --offline --locked --manifest-path src/node115-u256-decimal-scale/Cargo.toml
```

No masks, compiled identity, registration or gate. Map operations,
hook internals, unwind behavior and subsequent drain remain outside
this claim. Next resolve the two entry helpers' slot layouts.
