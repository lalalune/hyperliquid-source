# RE-010 · Node #115 action delay seconds

The component is `action-wire`. This packet extends the
[delay predicate comparison](../RE-010-node115-action-delay-bindings/README.md).
The Linux x86-64 input is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The working tree is based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Which actions are delayed?

The calls through slot 0x64e4f58 at 0x22ee347 and 0x548cad7 precede
the ALO calls through 0x64e4f60. The first slot resolves to 0x36c5b00,
which returns true only for indices 3 and 4, including nested actions.
A separate call at 0x3bece9c passes the action and a 64-byte configuration
to 0x36c3030. Both functions replace the action with the pointer at +0x20
for index 52. Both use index 20 for tags below 0x86.

| Index | Observed result of 0x36c3030 |
| --- | --- |
| 0 | Zero |
| 2 | Slot 0x64e8e18 to 0x41d5c40, stride 80 |
| 3, 4 | Zero if the byte at +0x20 is set, otherwise configuration +0x28 |
| 12 | Slot 0x64e8e10 to 0x3d29510, single modification |
| 14 | Slot 0x64e8e20 to 0x37b9ba0 and then 0x3bf0630, stride 56 |
| 44 | 4.0 |
| 52 | Recurse |
| Other 84 entries | Configuration +0x28 |

This distinguishes the two batch layouts. The earlier wave-8 label at
0x37b9ba0 calls it BatchModify. The linked table selects it for Order.
0x41d5c40 checks the 10,000-row cap before the flag and returns 0x158
with a reference to the batch on overflow. With a clear flag, empty and
all-ALO batches give zero seconds. This differs from the nonempty ALO
predicate. The single modification arm skips the insertion for kind 3.
The reconstruction models its result for one record. The model follows
the target insert and iterator helpers for the other kinds.

## Priority and error order

Order grouping byte 3 at action +0x58 selects the u32 bid at +0x5c.
Other groupings use the zero-bid route. It tests all rows for ALO, with
a zero delay on empty input. A positive bid scans the kind byte +9 and
stops at 3. Only kind 2 and selectors 0 or 1 at +0 pass, else 0xb7.
Asset at +0x20 is then checked. Values at or above 100,000,000 whose
last decimal digit is 0 or 1 yield 0xb9. A mix of ALO and IOC yields
0xba after the scan. All ALO returns zero. The remaining branch divides
the bid by 100,000,000.0 at 0x458cd0, caps against configuration +0x30
if its first word is nonzero and computes one minus the ratio to that
maximum. An invalid fraction yields 0xb6. Otherwise the fraction multiplies
the nonnegative difference between +0x28 and +0x20, then adds +0x20.
Names follow the [error literals](../../../src/action-wire/src/error_display/messages.rs)
and the arithmetic. Configuration fields and flags are inferred roles.

[seconds.tsv](seconds.tsv) covers both tables, nested records, the extra
wrapper case, the 10,000 limit, bid limits, asset boundaries, sentinels
and mixed kinds. Row triples are kind, selector and asset. Successful
results are the exact u64 bit patterns of the f64 at output +8. Error
tags are decimal in the table. The Rust tests compare all 331 cases.

[caller.tsv](caller.tsv) starts after the call at 0x3becea1 with a
synthetic returned record. Success 0x1a2 uses the value, optionally
floored at the configured default when caller +0x48 equals one. For all
five errors the path instead calls 0x3d08df0 and loads 0.4 at 0x459098.
The 36 probes stop at 0x3becf7a after multiplying by state +0x70.
The post-call inputs exercise the branch independently of the prior
dispatcher. Queue insertion and later numeric conversions remain unknown.

## Binary comparison

[dispatch.rs](dispatch.rs) adapts the independent #115 enum scaffold in
RE-010-node115-action-logic-byte-matches. [helpers.rs](helpers.rs) supplies
native record adapters to the active Rust implementation. Unused payloads
are opaque. [verify.py](verify.py) checks complete FDEs against two fresh
optimized object builds. [rebuilt.hex](rebuilt.hex) contains unmodified
object text and [records.json](records.json) retains raw target bytes,
source offsets, hashes, relocation fields and both tables.

| FDE | Raw equal | Normalization |
| --- | ---: | --- |
| 0x36c5b00..0x36c5b50 | 76/80 | PC32 +0x18 to table 0x79b850 |
| 0x36c3030..0x36c30f0 | 176/192 | PC32 +0x17 to table 0x79ae40 and GOTPCREL +0x69, +0x8d, +0xb7 |

Each field spans four bytes. All other bytes agree. The verifier checks
all 184 table destinations using the rebuilt PC32 addends and all three
indirect target slots. It rejects a changed opcode in either body. This
is relocation-normalized identity of these two callers. The helpers,
linker layout, data identity and whole-component identity remain open.

## Evidence

Change types: non-ui

Proof of change: The earlier active module exposed priority and ALO
classification. It could not compute either timing result. The new
`delay::DelayConfig` reproduces the selected dispatcher and scaled caller
outcomes. `Classification::is_cancel` follows the recursive boolean table.

Test results: [Offline output](validation.txt) includes the two builds,
the synthetic comparisons, locked library tests and Clippy. Run from the
repository root with Python 3.14 and Rust 1.95.0.

```sh
d=research/work-items/RE-010-node115-action-delay-seconds
python3 -B "$d/probes.py"
python3 -B "$d/verify.py"
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [validation.txt](validation.txt) records local runs.
[probes.py](probes.py) uses the existing offline instruction model with
synthetic memory and allocation hooks. The standard decoder stops at
the scalar UNORD predicate at 0x3bf073a. A packet-local step checks
the five instruction bytes, then models the self-comparison on xmm2.
No captured executable runs. The Rust arithmetic assumes finite,
nonnegative configuration values. Arbitrary invalid floats, runtime state,
allocation failure and the scheduler beyond the product are outside the
comparison. No progress gate is requested.
