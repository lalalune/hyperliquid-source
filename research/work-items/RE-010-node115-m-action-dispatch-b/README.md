# RE-010 #3924 · Action dispatch and the four neighboring LazyLock tables

Base 2014a59d0c9c9b36d5c2e21766adff8f8faa6645. Linux x86-64 #115 only.
ELF virtual addresses in artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Can the account-class slow path be distinguished from three adjacent
callbacks that have identical on-disk vtable bytes? The local
[dispatch inventory](../RE-002-node115-action-dispatch-data-closure/)
ties this data question to #3924. The [prior class probe](../RE-010-i3924-lazy-class-fallback/)
already compared the first table, both Locations and the path. It left
two external fields per method. The family comparison adds the three
other tables and their six methods and places those external fields for
all eight. No overlapping data rows appeared in research/data-windows
or the root registry at this revision. The technical gap is valid.
Issue authorship and current hosting status were unavailable offline.

## Evidence

- Change types: non-ui
- Test results: [Offline replay](offline.log) checks all 208 data bytes,
  10 dynamic relocations, 76 path bytes and 696 method bytes after placement.
- Proof of change: [Candidate rows](candidates.json) reference [linked sections](linked.bin)
  and [linker addends](records.json). They are shared rust-std dependency
  candidates for coordinator review. No first-party credit or gate changes.
- Runtime logs: [Static comparison and negative controls](offline.log).
  Neither the probe nor the captured ELF is executed.

Run from repository root with the pinned compiler and work/index/node-115-fde.tsv.

    p=research/work-items/RE-010-node115-m-action-dispatch-b
    python3 "$p/replay.py" > work/madb-check.log
    diff -u "$p/offline.log" work/madb-check.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

The log includes versions for Python, Capstone, pyelftools, rustc 1.95.0
and its rust-lld. The standalone script contains the exact subprocess
arguments, including -O -Cpanic=abort and the rust-src path remapping.
It writes the generated linker script, object and DSO under
work/m-action-dispatch-b. Adding --save regenerates the three candidate
files. family.rs is an independent MIT probe using Rust std (MIT/Apache-2.0).
The initial digest check read from pyelftools' current stream position
and failed before comparison. Replay seeks to zero before hashing.

## Observations

Capstone finds references in both 248-byte class gate FDEs at 0x52562e0
and 0x52563e0 to 0x64aa698, 0x64aa6c0 and the Once slot 0x64df9f0.
Each Rust input reader's PC32 edges identify a whole table and the shared
Location. Each table has zero drop, size and alignment 8, then two
R_X86_64_64 edges. LLD emits RELATIVE at +24 and +32. The 24-byte
Locations at 0x64aa6c0 and 0x64aa750 share once.rs at 0x44e31f,
line 219, columns 20 and 49. Only the referenced slice is compared.

| Table | Probe result bytes | FnOnce shim | Borrowed method | Bytes each |
|---|---:|---|---|---:|
| 0x64aa698 | 64 | 0x561fc40 | 0x5613900 | 93 |
| 0x64aa6d8 | 32 | 0x56202f0 | 0x56139b0 | 75 |
| 0x64aa700 | 80 | 0x5620080 | 0x5613a00 | 102 |
| 0x64aa728 | 24 | 0x561fbe0 | 0x5613960 | 78 |

The linker layout supplies observed addresses. Every method matches its
indexed FDE extent. The small DSO places its external GOT elsewhere,
giving 632/696 raw code bytes. Replay verifies each GLOB_DAT by symbol
and applies S+A-P to the two GOTPCREL fields per method using slots
0x64df830 and 0x64dffd0. Their node RELATIVE addends land on FDE starts
0x1680c10 and 0x5c9d1a0. No other code adjustment or data mask.
The log retains both method images. All 12 ordered wrong-table choices
pass raw comparison and fail edge comparison. Slot swaps, dropped
pointers, flipped size bytes, shifted path pointers and the other
Location also fail the relevant equality checks.

## Limits

Array lengths model copy widths. They do not establish application types
or ownership of the other three readers. Placement and method ordering
are hypotheses from the ELF, with no independent recovery of link order.
The two roles within each pair have indistinguishable unplaced bodies.
External callee identities are inferred from Rust symbols and slot use.
Their implementations, full module closure, unwind equivalence and
runtime behavior remain open. No seed addresses were available in the
catalogue. make doctor found the compiler. make verify reached packet
verification and was terminated before completion.
