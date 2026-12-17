# RE-010 · SystemBole error conversion in arm 56

Issue #3924, component `action-dispatch`, Linux x86-64 node #115.
The sole target is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `4b12198eff4326f57284464c52f7b9061971591d`. Addresses are
linked ELF virtual addresses. The node was read only as data.

## Observations

The switch calls at 0x2bda9f5, 0x2bdbda0 and 0x55f9c9c reach the three
entries below. In the central entry, 0x2c0bd56 compares the token at
payload +16 against the count at exchange +0xb8 before loading the kind
at +24. At 0x2c0bd67 the comparison uses the full first word. Zero skips
the amount. Otherwise the second word must be below 0x0ccc_cccc_cccc_cccc
and nonzero. The token, overflow and zero errors are 0xfa, 0x154 and
0x172. The overflow case retains the amount at error +8.

The [previous comparison](../RE-010-node115-evm-handlers/records.json)
had 13 non-relocation differences per body. The target stack reservations
are 0x118 and 0x90. Each error header receives a zero word at +6 before
a zero dword at +2. The old Rust builds reserved 16 extra bytes and
reversed those stores. The new conversion in [send.rs](send.rs) constructs
the error directly in the error arm, using the default six-byte array.
The compiler now produces both the observed frame sizes and store order.
The layout is an inference. No meaning is assigned to unused payloads.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, rustc and Cargo 1.95.0 and the locked admission dependencies cached,
run the following commands. The first three produced [offline.log](offline.log)
with the checkout prefix and dependency warnings omitted.

```sh
e=research/work-items/RE-010-node115-system-bole-layout
python3 -B "$e/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_system_bole_layout_115 tests.test_action_dispatch_evm_handlers_115 tests.test_action_dispatch_closure_115 tests.test_action_dispatch_switches_115
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test evm_handlers
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Both ThinLTO builds produced identical functions and
relocation lists. The 17 focused Python tests and 250 action-dispatch
Rust tests passed. Clippy passed. The Python controls mutate each linked
field and mask offset, swap the direct and timed callee, corrupt the
stack and header writes, and shorten a body. Rust cases cover token
precedence, truncated views, a high-bit presence word and amount edges.

Proof of change: [records.json](records.json) retains the source hashes,
compiler flags, offsets, old differences, relocation symbols, linked
destinations and comparisons for the complete Rust FUNC and target FDE
ranges. [rebuilt.hex](rebuilt.hex) contains only unlinked compiler output.

| FDE | Bytes | Raw equal | Equal outside relocations |
| --- | ---: | ---: | ---: |
| 0x2c0ba40..0x2c0bf9c | 1372 | 1319 | 1316/1316 |
| 0x29491d0..0x29492ec | 284 | 281 | 280/280 |
| 0x543a8a0..0x543a9bc | 284 | 281 | 280/280 |

Runtime logs: [Offline comparison and controls](offline.log).
The verifier uses the MIT EVM handler harness at the base revision with
its input and conversion replaced by the production
`src/action-dispatch/src/system_bole.rs` and the local ABI adapter.
The same input conversion runs in `selection.rs`. Only actual four-byte
PC32, PLT32 and GOTPCREL fields with addend −4 are masked. Applying all
16 bindings to the Rust output also reproduces the full bodies. The
direct and timed calls bind to 0x2c74e40 and 0x560a550 respectively.

Only the central entry belongs to the 105-FDE dossier. The harness
retains opaque call boundaries. The callees, source location data,
personality implementation, full exchange layout and downstream effects remain
outside the identity claim. No gate changes. The next open central
entries are SpotSend and Hip3LiquidatorTransfer.

## Cleanup and unwind records

Run `python3 -B "$e/unwind.py"` from the same shell to reproduce
[unwind.log](unwind.log). This rebuilds the code above, then checks two
fresh Rust object sets against the ELF unwind index. The verifier applies
the CIE backlink and PC-relative fields for function start, personality
reference and exception table. It compares every byte of the resulting
records, including padding. The central 84-byte FDE at 0x11899b0 uses
the 32-byte CIE at 0x103d604. Its indirect personality reference uses
slot 0x64efa28, relocated to 0x5cad7b0. The direct and timed 40-byte
FDEs at 0xd713bc and 0xf7e7e0 share the 24-byte CIE at 0xca6ed8.
Neither has a language-specific data area (LSDA).

The central 40-byte LSDA at 0x26cdb4 matches the object without changes.
Of five call-site ranges, two have landing pads. Offsets below are from
0x2c0ba40. The call names describe the Rust reconstruction.

| Protected range | Call offset | Callee | Landing pad | Action |
| --- | --- | --- | --- | --- |
| +0x28f..+0x2a7 | +0x2a2 | check1 (0x2c202b0) | +0x53e | 0 |
| +0x541..+0x54e | +0x549 | drop (0x2474630) | +0x556 | 1 |

The first path drops the iterator before resuming the unwind. If that
drop unwinds, the second pad calls panic_in_cleanup. The verifier
decodes the ranges, checks the call operands against the text evidence
and rejects seven single-byte mutations across the records. These
metadata comparisons add no text bytes or dossier entries.
