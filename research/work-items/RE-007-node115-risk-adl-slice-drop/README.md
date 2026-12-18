# RE-007 / #3916: auto-deleveraging slice destruction

Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Coordinates are ELF virtual addresses. Base revision: `ba48174391`.
Scope: upper-half risk lead `0x3da3bd0..0x3da3c0c` (60 bytes).
Intended files: this packet, `src/node115-risk-adl-slice-drop`, its new byte-window
shard and generated catalogue. No acceptance gate changes.

## Observations

The complete FDE reads a count at input+16 and an element pointer at input+8.
For each element it directly calls complete FDE `0x3d96a20..0x3d96ad9`, advances
648 bytes, and decrements the count. The zero-count branch makes no calls.
It neither frees the backing allocation nor changes the input header.
The only caller discovered by the inventory's instruction-validated rel32 scan
is `0x446c200`, at call site `0x44713b0`. The existing function inventory binds
that caller to auto-deleveraging using clearinghouse Locations and log strings.
The scan does not prove absence of computed function-pointer callers.

## Reconstruction and result

Independently authored Rust invokes `core::ptr::drop_in_place` on a slice of
648-byte layout stand-ins. Each element's Drop delegates to the declared
external `entry_drop` boundary. The original source type and its full field
layout remain unknown. The entry destructor is not implemented or credited by
this packet. Its older registry comparison is not used as reconstruction proof.

Two isolated `cargo +1.95.0 rustc --offline --locked --release --lib` builds
produce the same complete 60-byte function. Release uses opt-level 3,
panic=abort and `-C relocation-model=static`; these are reproduction settings,
not a claim about whole-node build flags. All 56 non-relocation bytes match.
The remaining four bytes are an unmodified compiler-emitted R_X86_64_PLT32
RELA for `entry_drop`, addend -4, at offset 36. The verifier checks the target
E8 operand reaches exactly FDE start `0x3d96a20`. No target operands are copied
into `bodies.bin`. There are no literal, GOT or vtable operands in this window.

The slice loop is credited only to dependency **rust-core**. `risk` records its
research allocation and caller association; first-party risk credit is zero.
No whole-component denominator is established. CFI, LSDA, the entry destructor
and the caller's remaining code are outside this comparison.

## Reproduction and controls

```
python3 research/work-items/RE-007-node115-risk-adl-slice-drop/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-risk-adl-slice-drop/Cargo.toml
```

`verify.py` checks the target digest, exact source/target extents, pinned caller,
all discovered callers, every source relocation and overlaps across all shards.
Six negative controls reject an interior callee address, a different real FDE,
a changed opcode, an expanded relocation mask, truncation and a rebuilt source
with a different element stride. The Rust test exercises empty and three-element
cases and checks order, stride and preserved storage/header, using an observing
destructor. It does not execute the captured node or establish destructor semantics.
`offline.log` retains both builds, comparison and controls before and after registration.

## Repository checks and remaining gaps

Initial `make doctor` found Rust 1.95.0 and native static tools; Ghidra was absent.
No connected REA tool was exposed in this session. Focused objdump inspection and
existing ELF/FDE parsing suffice for this bounded question.
Initial `make verify` failed before these edits on the existing
`RE-001-i11358-w11n11-metadata-content-gate/repository-test.log.gz` manifest digest.
That unrelated packet is preserved. Repository check results are in `checks.log`.
Full risk identity, a reviewed denominator and integrated behavior remain open.

Next: classify further uncompared upper-half inventory leads, keeping shared
library glue separate from first-party clearinghouse code.

Validation outcome: the packet verifier and its Rust test pass; byte-progress
snapshot tests (4) and overlap tests (7) pass. `make catalogue` and
`make catalogue-check` pass. The full `make test` was interrupted after a
partial run; it is **not** claimed to pass. `make verify` remains blocked by
the pre-existing manifest mismatch described above. Catalogue regeneration
also incorporates stale generated totals already present at the base revision;
those unrelated changes are not this packet's contribution.
