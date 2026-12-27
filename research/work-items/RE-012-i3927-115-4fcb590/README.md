# RE-012 #3927 | Freeze writer status field identities

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `3a2ab957b183a2955a8848616ff36a956d078d9c`. All addresses are ELF VAs.

[Wave34](../RE-012-node115-node-runtime-profiled-locks-wave34/harness/src/freezes.rs)
leaves Status.x18 and Status.x39d8 unnamed. The [latency packet](../RE-012-node115-abci-latency-windows/)
identifies serialized keys. The connection is the 40-byte suffix of the writer's
80-byte return, separate from the inner apply result studied in
[freeze-return](../RE-012-i3927-freeze-return-115/).

| Exchange | Writer return | Status | Timing record | Serialized key |
|---|---|---|---|---|
| +0x18 | +0x28 | +0 | +0 | hardfork_version |
| +0x28 | +0x30 | +8 | +8 | height |
| +0x39d8 | +0x38 | +0x10 | +0x10 | evm_block_num |
| +0x60 (12 bytes) | +0x40 | +0x18 | +0x20 | block_time |

## Observations

- At 0x4fcb86d the writer loads the record and saves its height in R15.
  The no-schedule arm reuses R15 in RSI. The scheduled arm reloads the
  record at 0x4fcb89c and takes RSI from that record. At 0x4fcb926..0x4fcb962
  CL and R15 go to return +0x20 and +0x18, while RAX, RSI, RDX, 12 time
  bytes and DIL fill +0x28 through +0x4c. The staging base is rsp+0x50.
  Five 16-byte moves each way through rsp+0xb0 preserve the order.
  At 0x4fcbb80 five chunks go to the saved RDI destination.
- Scope 0x4f122c0 forwards the destination via RBX to 0x4fcb590 at
  0x4f1234c or 0x4f12b02. The caller at 0x5a6ea10 supplies rsp+0x60.
  It saves the first flag separately at rsp+0x5c and copies 16+16+8 bytes
  from rsp+0x88 to rsp+0x550. At 0x5a6f99e RSI addresses this copy.
  EDX receives literal 1 independently of either flag. File offset 0x1596d8
  binds slot 0x64ebbc0 to 0x51c9a70 via R_X86_64_RELATIVE.
- On the recording path the sampler moves the first 16 bytes via rsp+0x60
  and the third word via R13. R14 addresses the time. At 0x51c9c18..0x51c9c63
  the record starts at rsp+0x10, with elapsed time inserted before block time.
  The second freeze byte (+0x24 in Status) lies just beyond those time reads.
  RDX passes through R12 in 0x4e3d2c0 and RBX in 0x50e6e50 to become RDI
  in 0x51c9fd0. There RCX selects each value beside its RIP-relative key.

## Inference and limits

The key names describe these return slots on this path. They do not establish
the original Rust declarations. layout.rs models opaque reply words, byte
flags and a 12-byte time. Padding has no assigned meaning. The two heights
have distinct sources on the reload path. No runtime divergence is claimed.

replay.log retains the exact slices and complete FDE body hashes. Replay
checks the three word mappings, direct targets, slot and selected operands.
Register lifetimes, intervening calls, time and copy chains are manual static
review assuming normal returns and preserved registers. No exhaustive CFG,
alias, helper, unwind or whole-ELF identity proof. No masks or gate changes.
original.log is verbatim wave34 offline.log lines 3032–3046, source log SHA-256
`4c5348ab81e3a08d8421c413bf4f5eec54ca84017f67827554e74fe4b8ddea2e`.
Its alignment diagnostics remain historical (see wave34's later 70-reference
check). The 2261 vs 2248 extent mismatch and CFI/LSDA failures remain.
Next compare stack allocation with the full inner Applied layout.

## Evidence

Change types: non-ui

Test results: Darwin arm64, Python 3.12.14, Capstone 5.0.7, rustc 1.95.0
(59807616e). From repository root with the pinned ELF and installed target

```sh
p=research/work-items/RE-012-i3927-115-4fcb590
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
sed -n '3032,3046p' research/work-items/RE-012-node115-node-runtime-profiled-locks-wave34/offline.log | cmp - "$p/original.log"
python3 -I -B "$p/replay.py" | cmp - "$p/replay.log"
t=$(mktemp -d)
for i in layout second; do
  rustup run 1.95.0 rustc --target x86_64-unknown-linux-gnu --crate-type lib --emit=obj "$p/layout.rs" -o "$t/$i.o"
done
cmp "$t/layout.o" "$t/second.o"
shasum -a 256 "$t/layout.o"
```

Proof of change: Three descriptor words mapped to literal keys. Five in-memory
displacement mutations rejected after digest validation. Two compile-only
objects agreed at SHA-256 `65209aea4acb755544c55fbeaaaf7b35aa9f0c96aefc2b9c3695ef03a9fedaea`.
No new compiled writer comparison or execution.

Runtime logs: [offline replay](replay.log), [prior comparison excerpt](original.log).
