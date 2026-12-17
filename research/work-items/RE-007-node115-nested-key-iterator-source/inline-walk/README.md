# RE-007 #3916 filtered walker inlining and call placement

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e71b9f4664d60f66be72f95939c1a92d82c5dbf6. Can the assigned Rust
walker itself emit the three observed tree calls with both scans inline?

## Reproduce

From root, fresh directories, rustc 1.95.0, Python 3.12.3, Capstone 5.0.7
and GNU objdump 2.42. Static analysis only. No probe or target execution.

```bash
set -eo pipefail
p=research/work-items/RE-007-node115-nested-key-iterator-source/inline-walk
bash "$p/build.sh" work/scan1 | diff - "$p/results.txt"
bash "$p/build.sh" work/scan2 | diff - "$p/results.txt"
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Change types: non-ui

Test results: Both ThinLTO builds agree, three crate tests passed.
Runtime logs: results.txt preserves raw objects by section, relocations,
linked candidates, target bytes, input hashes and swapped-call controls.
Proof of change: The prior typed-tree probe took tree addresses downstream
and produced a 1,009-byte walker. Holding both addresses live in the same
crate via roots.rs gives an 813-byte baseline with separate Child calls.
Only the scratch copy then adds inline(always) to Entries::next and
Child::next_match. This yields a 1,121-byte walker whose only calls are
inner, outer, inner, like both exact target FDEs at ELF VAs
[0x5acec10,0x5acf069) and [0x5acf070,0x5acf4c9). The first target's
calls at +0x133, +0x1bc and +0x393 correspond in order to candidate
+0x103, +0x150 and +0x3b3. See native-filter for collector xrefs.

The observer's two function addresses identify the symbols independently
of walker order. PC32/GOTPCREL placement as in typed-tree reproduces
both complete helpers at 0x5139a50 and 0x51356d0 (534 and 552 bytes).
The three PLT32 fields use symbol VA minus field VA minus four. Swapping
destinations fails both comparisons. No masking. Each placement is a
separate hypothetical link, eight bytes longer than the target.

## Limits

Zero of two walkers equal before or after placement, 924 differing
positions each including tail. No new registration or gate. Compiler
options are experimental. No claim about original source annotations,
exception metadata or complete ELF. Next compare live cursor transitions
of this compiled variant with the target under identical memory inputs.
