# RE-009 #3923 / #11359: timestamp state-root encoding (partial window)

Component: abci. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `06873047c6`. Independent Rust with vendored chrono 0.4.38.
All addresses below are ELF virtual addresses. Static analysis only; neither
captured node nor visor was executed. No acceptance gate changes.

## Observations

The complete target FDE is 0x141b1e0..0x141b3a3 (451 bytes).
Twelve descriptors listed in records.json have size 12, alignment 4,
visitor 0x3d5e950 and constructor 0x3d5e820. The visitor is a six-byte
indirect jump through slot 0x64df5a0 to 0x141b1e0. The checker verifies
these relocated pointers, descriptor sizes and FDEs from the digest-bound ELF.

The first argument contains a packed calendar and time: the signed year
is the first word shifted right 13, ordinal is bits 4..12, seconds within
the day are the next word, and nanoseconds are at +8. The calendar calculation
uses Gregorian 400-year cycles and the Unix epoch offset of 719163 days.
The leaf receives signed LE64 Unix seconds followed by LE32 nanoseconds.
There is no length prefix. The two writes are separate, use strict remaining
capacity comparisons and share the buffered fallback at 0x141adb0.
A branch returns the not-leaf result without reading the timestamp.
Errors print the same `hash error` diagnostic and processing continues.

## Implementation and comparison

writers.rs checks the branch/leaf variant; time.rs calls chrono's timestamp
and subsecond methods and writes both fields. The manifest uses edition 2021,
rustc 1.95.0 (59807616e), opt-level 3, checked overflow, ThinLTO, 16 CGUs,
tikv-jemallocator 0.6.0 and emitted relocations with linker relaxation disabled.
All Cargo dependencies are local paths. The verifier builds twice with distinct
empty Cargo homes and target directories and requires identical complete ELFs.

**Only 0x141b1ff..0x141b3a3 is registered (420 bytes).** It corresponds to
bytes 26..446 of the compiled function. All 360 non-relocation bytes match;
all 15 four-byte fields are independently decoded and destination-checked
in both images using the root-writers verifier. The unchanged compiled suffix
is stored in bodies.bin. No target operand is copied into compiled code.
Records retain raw differences, source and target FDE boundaries and the
separate source and target window starts. The 432-byte buffered fallback is
also compared as supporting evidence and is not registered by this packet.

The initial attempt to match a complete 451-byte function failed: the chrono
probe is 446 bytes. The target loads eight bytes then shifts to obtain the
seconds; the probe uses two four-byte loads. The initial raw failure is retained.
Reference-passing and NaiveDateTime variants were 461 bytes; a packed-layout
arithmetic experiment was 468 bytes (446 with normal inline). Those experiments
are not credited or shipped. The original source semantics are retained.
The unmatched 31-byte target prefix remains a gap; this suffix does not close
full-function identity. The branch/load-prefix observation comes from target
disassembly, not from an identity claim.

The verifier rejects an opcode mutation, truncation, changed relocation kind,
and redirects on both sides of each of the 15 fields (33 controls).
Offline Python tests check descriptor corruption, recorded bytes, fresh-proof
replay invariants and registry pins. Rust tests cover negative Unix seconds,
fractional seconds, leap seconds, BCE dates, century/leap-year boundaries,
invalid calendar construction, branch rejection and ten buffer capacities.
The tests execute only independently compiled Rust.

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
GNU binutils 2.42, Rust/Cargo 1.95.0 and a C toolchain):

```sh
python3 research/work-items/RE-009-node115-abci-low-root-timestamp/verify.py
python3 -m unittest -v tests/test_abci_low_root_timestamp_115.py
```

Run Cargo tests with an empty CARGO_HOME and a target directory under work/:
`cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-009-node115-abci-low-root-timestamp/Cargo.toml`.
Raw build/comparison and test output is retained in offline.log. Verify packet
hashes with `sha256sum -c MANIFEST.sha256` from this directory.

## Limits and next step

This establishes a timestamp leaf encoding relevant to real root formats in
#11359, not checkpoint synchronization, certificates, or a full state-root
comparison. Actual root/slot fixtures and runtime captures are absent.
Descriptor ownership beyond the listed references, input validity rules,
transitive callee identity, unwind/data closure and the ABCI denominator remain
open. Callee bindings inherit the separately documented root-writers scope:
for example, I/O error-drop and BLAKE3 update implementations need not be
byte-identical. Next resolve the entry ABI/code-generation difference before
claiming the complete timestamp visitor.
