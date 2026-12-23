# RE-012 #3911 TCP decoded errors, part-transport-16

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The independent `src/node115-tcp-bincode-error/lib.rs` has no Cargo dependencies.
Its inline tests and `tests/adversarial.rs` previously required rejection starting
at tag 4. The downstream bincode-fork crate reexports it and its codec boundary
comparison covers 0–3. This extends convert from four to seven decoded variants.
The [codec inventory](../RE-005-node115-bincode-fork-codec/README.md) already names
the variants and serialization window node115-fp-w4-16087a0 already covers the
formatter. No new registerable compiler bytes, normalization or gate credit.

## Static observations

The verifier reads six PC-relative .eh_frame records directly and checks full
instruction decoding within those bounds. See offline.log for the addresses,
selected disassembly and results. The adapter at 0x1609a80 takes the address
of 0x16087a0. The latter loads the byte through the referenced error and adds
a signed dword from 0x46a86c indexed by that byte times four to the table base.

| Tag | Target block | Fields and Debug dispatch via R_X86_64_RELATIVE |
| --- | --- | --- |
| 4 | 0x1608902 | NonZeroTypeIsZero, non_zero_type at +1 by reference via 0x6403220 to 0x1609930 |
| 9 | 0x16089bd | ArrayLengthMismatch, required at +8 directly via 0x6403160 to 0x1607e10, found at +16 indirectly via 0x64031e0 to 0x1607fc0 |
| 14 | 0x1608873 | CStringNulError, position at +8 indirectly via 0x64031e0 to 0x1607fc0 |

Tag 9 keeps the first address in r14, passes it in rcx, then jumps to
0x1608b22 to pass the saved second pointer by reference. Tags 4 and 14
reach 0x1608d5d, the latter through 0x1608d02. Both calling sequences
resolve 0x64dfad0 to field writer 0x167d950 and converge at 0x1608d63.
On successful ordinary formatting the close at 0x1608d91 uses two bytes.
The type callback indexes lengths at 0x46aa30 and pointers at 0x6403308.
The two numeric callbacks load qwords with different indirection, use
digit pairs at 0x46ea12 and call 0x167e9d0 via 0x64dfa00.

## Interpretation and limits

Use the [TCP caller and default Debug premises](../RE-001-node115-tcp-bincode-error-format/README.md)
including successful allocation and cached backtrace state 1. These are local
owned messages for already-decoded values. The probe compares optimized Rust
to a static interpretation using ELF strings, punctuation, type entries and
Python unsigned decimal conversion. Invalid type bytes 12–255 are a Rust
boundary preserving the frame allocation. Native invalid discriminants have
no inferred behavior. Equal lengths and arbitrary positions exercise formatting
without asserting decoder reachability. Eleven variants, wire decoding, native
allocation, unwind, alternate formatting and whole-node equivalence remain open.

## Evidence

Change types: non-ui

Test results: Linux x86-64 rustc 1.95.0. Base probe on b4817022ae0737c414368847ad8a44fc441a6828
(base.log) rejected all three zero-payload examples. The crate was unchanged
through 98827506961288d8db81c904c03a5038cb9adc07 before this patch.
Replay from repository root with Python 3.11+, Capstone and pyelftools.

```sh
p=research/work-items/RE-012-node115-part-transport-16-proof
s=src/node115-tcp-bincode-error
printf '%02x%046d\n' 4 0 9 0 14 0 | bash "$p/run-probe.sh"
python3 "$p/verify.py"
cargo +1.95.0 test --locked --offline -j2 --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test --locked --offline -j2 --manifest-path "$s/Cargo.toml" --release
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: after.log shows the same three inputs. All 256 type bytes
and two 13 by 13 numeric grids include poisoned inactive bytes, decimal
transitions, bit 63 and u64::MAX. The probe checks output tag and logical
release for each success. After authentication three in-memory mutations
redirect tag 4 to tag 3, alias found to required and damage digit pair 00.
Each must fail its own semantic check.

Runtime logs: base.log, after.log, offline.log and rust.log. Static analysis
and independent Rust execution only. No captured executable was run.
