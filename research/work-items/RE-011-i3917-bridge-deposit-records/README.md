# RE-011 #3917 · Bridge2 finished deposits and vote statistics

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base cfdf3da980. All four extents below were unregistered. Addresses are
ELF virtual addresses, with exclusive ends from .eh_frame.

| Record | Writer in the probe | Extent | Equal fixed bytes | RELA fields |
| --- | --- | --- | ---: | ---: |
| FinishedDeposit | Vec | 0x29216a0..0x292197a | 682 | 12 |
| FinishedDeposit | FallibleWriter | 0x2921980..0x2921b28 | 372 | 13 |
| DepositVoteStats | FallibleWriter | 0x2921bb0..0x2921d65 | 389 | 12 |
| DepositVoteStats | Vec | 0x29220d0..0x29223b9 | 697 | 12 |

## Observations

The state serializer at 0x291e600 references finished_deposits_data
at 0x291e6b0 and calls 0x222f910 at 0x291e7ed. The two calls at
0x222fc92 and 0x222fe1b serialize the value. They take the address at
+20, the unsigned amount at +0 and the time at +8, in that wire order.
The named keys are u, s and t. The address uses a 42-byte buffer for
the 20-byte value through GOT 0x64e4d08, resolved to 0x2eabb50.

The dvs key at 0x291e882 leads through 0x2d571d0 to 0x22688c0. Calls
at 0x2268c42 and 0x2268dcb reach the statistics writers. At 0x2921bc7
the first writer reads a 32-bit word at +16 and two 64-bit counters
at +0 and +8. The comparisons at 0x2921bd3..0x2921be6 add one per
nonzero value to the container length. The corresponding fields are
ms, nv and ne. The probe models ms as an optional Time and skips either
zero counter independently. These record names follow the existing
[reader evidence](../RE-002-node115-elf-json-struct-readers/src/first.rs).

## Build and interpretation

The Rust probe uses the [existing address implementation](../RE-011-i3917-bridge-buffered-votes/lib.rs),
chrono 0.4.38, Serde 1.0.229, rmp-serde 1.3.0 and rmp 0.8.14. A plain
derived Time wrapper inlined the newtype call, giving lengths 735, 429,
442 and 750 in table order. An out-of-line Serde newtype call and
a second harness user with a runtime name preserve the name argument.
All four compiled callers reference the exact four bytes Time at 0x459f78.

The two time helpers at 0x226cf70 and 0x226f130 are separate dependencies.
The verifier pins both full target hashes and distinguishes their calls
to 0x227e5c0 and 0x227e960. Both also call 0x227e720. See the
[time helper evidence](../dex-registry-hip3-subrecord-helpers-115/).
The local time adapter is 189 bytes versus the 172-byte target helpers
in the exploratory build. No helper identity, dependency credit or
original build configuration is claimed.

[records.json](records.json) preserves the raw differences, unlinked
object hashes and each four-byte PC32, PLT32 or GOTPCREL binding.
All 2,140 bytes outside the 49 fields agree. No raw-equal bodies,
placed operands or gate change. The two sequence collectors remain
separate recovery targets.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0, release optimization 3,
16 codegen units, checked overflow. Two clean builds agree. The tests
exercise both writer modes, named and compact encodings, field offsets
and all eight combinations of optional time and omitted counters.

Proof of change: Zero prior overlaps and one exact registration per FDE.
The verifier rejects 49 redirected operands, four body corruptions,
seven changed literals, eleven shifted call targets and a wrong GOT helper.

Runtime logs: [offline.log](offline.log) includes the pre-registration
comparison, replay and tests. No captured binary was executed.

```sh
d=research/work-items/RE-011-i3917-bridge-deposit-records
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
python3 -m unittest tests.test_bridge_closure_115 -v
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
