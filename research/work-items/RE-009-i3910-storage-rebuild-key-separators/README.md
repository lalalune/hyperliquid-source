# RE-009 / #3910: Rust bytewise index-key separators

Component: storage, RocksDB dependency behavior. Target: Linux x86-64 hl-node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54` (coordinator/w11).
Independent MIT implementation: `src/node115-db/src/block_reader/key_separator.rs`.
No shared registry or gate changes. No captured code executed or emulated.

## New increment and overlap

The existing `re-002-node115-bytewise-comparator-115` packet established these
operations and supplied a Python model. This increment does **not** claim those
observations as new. It supplies the missing Rust implementation in the storage
crate, independent boundary tests, and a compiler-produced comparison for all
three complete functions. Repository search found no non-vendored Rust versions
of these routines; prior index encoder/candidate/restart packets leave key
shortening outside their implemented scope. The digest-bound seed catalogue is
empty. Existing source/component records were consulted only to select scope;
no inventory/literal interpretation or regeneration was performed.

## Evidence and ownership

`observations.json` and `target.asm` revalidate the original ELF VA ranges:

| Operation | Complete indexed FDE | Target bytes | Rust bytes |
| --- | --- | ---: | ---: |
| Short successor | 0x61bd990..0x61bd9d9 | 73 | 42 |
| Forward separator | 0x61bd9e0..0x61bdaa1 | 193 | 237 |
| Reverse separator | 0x61bdab0..0x61bdb1b | 107 | 119 |

Replay authenticates the full ELF digest, FDE records and their indexed file
offsets, all 373 target body bytes, complete instruction decoding, and internal
branch destinations. Ownership is corroborated by R_X86_64_RELATIVE vtable
slots 0x64d70e0, 0x64d70d8 and 0x64d71f8 respectively. The preceding comparator
packet supplies class naming; the present replay checks the relocation values.
These are dependency comparator functions, not first-party `db` attribution.
No exhaustive indirect caller census is claimed.

The only external control transfers in these bodies are respectively one, two
and one tail jumps to 0x63f0ff0. Replay resolves its GOT slot 0x64ee448 through
.rela.plt to C++ `basic_string::resize(unsigned long, char)`. No dynamic
relocations occur inside the three target bodies. The successor increments the
first non-ff byte. The forward separator preserves equal/prefix inputs and
incorrect ordering; when incrementing the mismatch would equal the limit, it
searches the remaining suffix for a non-ff byte. The reverse separator only
truncates after a greater mismatch. These are established semantics being
implemented, not new source claims. Raw instructions are retained compactly.

## Rust recovery and comparison

The public functions mutate Vec user keys. Their complete ordinary byte
transformations are recovered; they do not strip internal-key sequence trailers
or choose a comparator. Native string layout, terminator stores, resize library
behavior, exceptions and allocation identity are outside this Rust API.
Inputs are arbitrary byte strings; empty, prefix-related and reversed-order
inputs have defined no-change behavior. No UTF-8 assumption is made.

Two independent compilations of the actual module with Rust 1.95.0,
`--edition 2024 --crate-type lib --crate-name storage_separator_recovery
-C opt-level=3 -C panic=abort --emit=obj`, produce identical objects.
`observations.json` retains exact flags, object/source/body hashes, full compiler
body bytes, control transfers and relocation offsets/types/addends/symbols and
sections. No padding, truncation, byte transplantation or normalization is used.
All three comparisons are **extent mismatches**, not raw or normalized matches.
The Rust successor has no helper relocations. Forward/reverse Rust bodies retain
three/two bounds-panic calls respectively (R_X86_64_GOTPCREL), plus PC-relative
panic-location data references. Those differ from the target resize closure;
no helper/data or ABI equivalence is asserted. Source compilation uses a
repository-relative path so the comparison does not embed the checkout path.

## Reproduce and controls

From repository root, on Linux x86-64 with Rust 1.95.0, Python 3, Capstone 5.0.7
and pyelftools 0.33 (inspection also used GNU objdump 2.42):

```sh
make doctor >work/w6-doctor.log 2>&1
make verify >work/w6-verify.log 2>&1
python3 research/work-items/RE-009-i3910-storage-rebuild-key-separators/replay.py
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml --lib
sha256sum -c research/work-items/RE-009-i3910-storage-rebuild-key-separators/MANIFEST.sha256
git diff --check
```

Doctor and verify passed before edits (10,599 packet manifests checked).
Replay passed in debug and optimized overflow-checked modes: 116,281 pairs
from all strings of length 0..4 over {00,01,fe,ff}; 131,072 cases covering every
mismatch byte pair with/without a limit suffix; six fixed regressions; seven
long-prefix boundaries up to 4,096 bytes. Each case checks all three operations.
The forward oracle enumerates incremented prefixes and selects the earliest
one below limit, independently of the implementation's branch structure.
Reverse tests independently enumerate qualifying unchanged prefixes. Controls
cover ff tails, empty strings, embedded zeros, equal/prefix keys, strict limit
exclusion, opposite ordering and all-ff exhaustion. Six compiled mutants alter
ff detection, strictness, suffix presence, forward/reverse ordering or tail
selection; all are rejected. Only authored test executables run.

The storage library's 19 tests passed offline with two build jobs. Replay raw
output is in `validation.txt`; verbose doctor/verify/Cargo and rejected-mutant
logs stay under ignored `work/`. Full-suite/catalogue validation remains
coordinator-owned. `make reproduce` is not applicable: no inventory/literal
analysis changed. Manifest and diff checks passed.

## Remaining gaps

This closes three Rust helper recoveries, not the original RE-009 full task.
The index-builder comparator dispatch and internal-key adapter still need
integration validation. No full SST writer, lookup path, native string ABI,
whole-module denominator or whole-node identity is established. No gates are
requested. Next bounded question: validate the internal-key adapter's decision
to accept shortened user keys and append the sequence trailer.
