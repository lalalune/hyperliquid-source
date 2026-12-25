# RE-010 · Delay selection inside wrapped action dispatch

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `540fb0eb02b523e8d0480b8106a29959895d068f` plus this packet and
a single registry entry. Does the full delay selector at 0x36c3030 match
an unmodified compiler object, and where is it used?

## Scope and provenance

The [withdrawal](../RE-005-node115-wire-low-wave1-withdrawal/) removed
the former action-wire comparison using placed.bin in e49186a20f3.
That record stays withdrawn. The earlier MIT
[selector](../RE-010-node115-action-delay-seconds/dispatch.rs)
and [adapters](../RE-010-node115-action-delay-seconds/helpers.rs)
build from the active action-wire delay definitions. The two fresh Rust
objects agree. The entire function section equals the 192 bytes at
decoded offset 80 of the original [unplaced capture](../RE-010-node115-action-delay-seconds/rebuilt.hex).
All four displacement fields in this source are zero. No placement,
padding changes or target byte writes are used.

The [dispatch inventory](../RE-010-node115-action-dispatch-function-inventory/)
found one caller at 0x3becda0 and classified this selector as a private
callee. Its action-wire owner entry was a lead based on an earlier
registration. The three wrapped dispatch callers reach the same preflight
through GOT 0x64e7e98. The new window follows that caller evidence under
action-dispatch. Ownership remains provisional. There is one comparison
of this VA in the registry. The existing 0x36c5b00 predicate is separate.

| Caller | Call site | Destination |
| --- | --- | --- |
| Central 0x2c69220 | 0x2c69416 | 0x3becda0 |
| Recording 0x55f4760 | 0x55f495c | 0x3becda0 |
| Timed 0x55f4d60 | 0x55f4f56 | 0x3becda0 |
| Preflight 0x3becda0 | 0x3bece9c | 0x36c3030 |

## Comparison

[check.py](check.py) checks the caller bytes and target-relative slot,
builds with the existing Rust 1.95.0 script twice, and checks both against
the original raw records. ELF FUNC, target FDE and compiler FDE span
192 bytes. CIE and CFA agree. Neither side has an LSDA or personality.
The node and compiler agree at 176 of 192 raw bytes and all 176 outside
the four recorded fields. Each has width four and addend −4.

| Offset | ELF kind | Linked reference |
| --- | --- | --- |
| 0x17 | PC32 | 0x79ae40, 92 signed switch offsets |
| 0x69 | GOTPCREL | 0x64e8e10 → 0x3d29510, modify |
| 0x8d | GOTPCREL | 0x64e8e18 → 0x41d5c40, batch |
| 0xb7 | GOTPCREL | 0x64e8e20 → 0x37b9ba0, order |

Each switch cell must agree with its compiler addend and land on a
decoded instruction boundary. Negative controls flip one bit in each
body byte, including all 16 displacement bytes, then in each of the 92
switch cells. The test rejects all 284 changes. The three helpers,
the caller body, the table as a separate data object and whole-program
identity receive no credit here.

## Evidence

Change types: non-ui

Test results: [Four dispatch tests and nine withdrawal and archive tests](tests.log) passed. Linux x86-64, rustc 1.95.0, Python 3.14.10, Capstone 5.0.7, pyelftools 0.33. The archived placement remains excluded.

Proof of change: [Object and frame records](evidence.json) bind the input hashes, call operands, relocation fields and switch data. [Preflight](../../../src/action-dispatch/src/selection/preflight.rs) reads the delay before dispatch. Its tests cover the 331 detached inputs and the distinction between malformed records and native timing errors.

Runtime logs: [Offline comparison and interpretation](offline.log) includes 331 selector cases and 36 caller cases. The [existing probe](../RE-010-node115-action-delay-seconds/probes.py) uses synthetic records, allocation hooks and a local model for one scalar unordered comparison. Its caller cases begin after the selector call. No captured program ran. The checks assume finite nonnegative timing settings.

```sh
t=research/work-items/RE-010-node115-dispatch-delay-selector
python3 -B "$t/check.py"
python3 -B research/work-items/RE-010-node115-action-delay-seconds/probes.py
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test preflight_delay --test wrapped_handlers
python3 -B -m unittest -v tests.test_action_wire_low_wave1_withdrawal_115 tests.test_action_wire_i3912_relocations_wave1_115
(cd "$t" && sha256sum -c MANIFEST.sha256)
```
