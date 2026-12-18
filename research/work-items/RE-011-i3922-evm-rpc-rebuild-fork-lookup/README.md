# RE-011 #3922: fee-history fork-condition lookup compiler recovery

Component allocation: evm-rpc, at its chain-spec dependency boundary. Target:
Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `1f0f5564caf627047973d7736eff1c40ec380767` (coordinator w15 snapshot).

## Result and scope

This independently authored Rust candidate recovers the complete lookup at
**0x2692260..0x2692438 (472 bytes)**: borrow the name from a consumed boxed
trait object, search a string-keyed B-tree, copy a 56-byte condition or return
absence, and destroy the box on normal return or name failure. This supplies
an executable typed implementation and the previously missing compiler-body
comparison. The original semantic observations belong to
[base-fee parameters](../RE-011-node115-fee-history-base-fee-params/README.md);
this packet does not repeat their emulation or claim new native observations.

Two independent compiler builds produce the same **435-byte, 116-instruction**
body versus **472 bytes, 126 instructions** in the native complete FDE.
**Extent mismatch: no raw identity, aligned-byte score or normalization masks.**
The compiler outlines the Box deallocation on the destructor-unwind path;
the target inlines it. Register allocation and branch displacements also differ.
The entire source and native bodies are retained as hex in `comparison.json`
and bounded disassemblies, without padding, transplantation or truncation.

Only this new evidence directory changes. No existing registered or
manifest-pinned source file, registry, generated file or gate is edited.
`inputs.json` contains the exact focused component/seed/inventory records used,
not hashes of mutable whole registries. No window at this start was registered
on the inspected snapshot. The earlier receipt-clone result is not repeated.
The selected native function is shared chain-spec machinery used by fee history;
exclusive first-party evm-rpc ownership is **not** claimed.

## Static evidence and assumptions

Coordinates are original ELF VAs, end exclusive. The actual `.eh_frame_hdr`
entry leads to FDE **0x112b124**, CIE **0x103d604**, LSDA **0x22c610**.
Replay parses that entry and CIE/FDE with pyelftools, verifies the executable
body's complete decode and every local branch destination, and authenticates
the entire target image. The direct caller at **0x2a2136b** targets this start.
This is one verified caller, not a whole-image xref census. LSDA/CFI raw identity
with the compiler output is not measured.

The Rust `ForkMap` has a 24-byte prefix followed by a `BTreeMap<&str, Condition>`.
The native root/height reads are at +0x18/+0x20; its nodes have 16-byte borrowed
string keys, 56-byte values, a u16 count at +0x322 and edges at +0x328. Lookup
compares common bytes with `memcmp`, then lengths; it descends the selected
edge on a miss. The success arm copies 56 bytes; the absent arm writes tag 6.
The name method uses vtable +0x30; a nonnull destructor is called through slot 0.
Deallocation reads size/alignment from +8/+16 and skips zero size.

`Condition` is explicitly a **layout-equivalent representative**, with six
Copy variants and six u64 payload words. Original variant names and exact
per-variant fields are unknown. It preserves the tested tag/payload space;
it is not a recovered public chain-spec API. Three preceding trait slots and
the map prefix are similarly positional, not newly identified semantics.
The map must be valid and string keys immutable; corrupt Rust pointers or enum
discriminants are not valid test inputs. Normal Rust allocation and valid
helper-return contracts apply.

## Relocations and helper closure

All nine native calls and all nine compiler calls are recorded with actual
ELF RELA entries (seven source relocations). No operand is silently masked.

| Native call | Compiler role | Qualification |
| --- | --- | --- |
| 0x2692282, vtable +0x30 | name at source +0x22 | Slot agrees; concrete runtime implementation remains open |
| 0x26922ef, GOT 0x64dfb50 | `memcmp` at +0x8f | Target dynamic relocation names `memcmp`; implementation is external |
| 0x26923a0, register indirect | destructor at +0x13f | Runtime destructor and vtable identity remain open |
| 0x26923c6, GOT 0x64df4a0 -> 0x635de30 | `_rjem_sdallocx` at +0x165 | Argument shape recovered; allocator is not reproduced |
| 0x269240b, same allocator slot | outlined `Box::drop` at +0x186 | Target inlines this unwind-path deallocation; source helper unclosed |
| 0x2692414 and 0x269242d | `_Unwind_Resume` at +0x18e/+0x1a8 | Target calls 0x63f0a50; no unwind runtime identity claim |
| 0x2692425 -> 0x26b6500 | boxed-trait drop glue at +0x1a0 | Role correspondence, not helper body identity |
| 0x2692432, GOT 0x64df4c0 | `panic_in_cleanup` at +0x1ad | Target relocation retained; runtime equivalence unproved |

`allocator.rs` is a compiler call-shape shim that forwards to libc. It is **not**
jemalloc, is not suitable as a replacement aligned allocator, and is never
executed by this replay. The authored behavioral tests use the normal system
allocator. No captured binary or captured instructions are run or emulated.

## Reproduce

From repository root, no arguments or historical Git objects are needed:

```sh
python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-fork-lookup/replay.py
```

Requirements: installed rustc 1.95.0, Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33; exact compiler identity is in `comparison.json`. Compilation
uses edition 2024, opt-level 3, overflow checks enabled, one codegen unit.
The allocator shim is a local rlib; the candidate is emitted as an ELF object.
No Cargo dependency, network, source cache, machine-specific path or crate hash
is required. Builds are sequential, within the two-job limit. Temporary
products go under ignored `work/`; only authored test executables run.
`--write` explicitly refreshes records before manifest generation; normal replay
validates the manifest, recompiles twice, tests, and compares sealed results.

The tests cover **4,029** successful/absent queries against an independent
linear byte-equality oracle, with map sizes 0..1024, reversed insertion, all six
condition tags, nonuniform/max payload words, empty and prefix names, embedded
NULs and Unicode boundaries. They check exactly one name evaluation and one
owner destruction. Four injected name/destructor failures preserve ownership
and map contents. Zero-size and 64-byte-aligned owners and explicit type sizes
are checked. Native allocator failure and a simultaneous name/destructor panic
are outside this test contract.

Controls: **15** target operand mutations are rejected with outer hashes
bypassed; **4** source-record integrity corruptions are rejected by exact
comparison; **4** compiled behavioral mutants (ignore name, always absent,
leak owner, skip name on empty map) fail the same Rust suite. These synthetic
models and corruption checks are not target-runtime differential execution.

For path isolation, copy only this packet into each of two new roots under
`work/`, preserving `research/work-items/<packet>/`; provide the authenticated
target at each root's `artifacts/node/115/hl-node` (a symlink suffices). Run the
same no-argument replay in each root. Each replay must match the same sealed
body and relocation record. Python independently compares all copied `.rs`
and replay source hashes before and after, without a Cargo/registry hash.

## Verification and remaining gaps

See `verification.txt` for actual commands, results and preserved failures.
`make doctor` passed; baseline and final `make verify` fail on the existing
packet digest mismatch for `../../../src/node115-base/src/l1_map.rs`.
`make reproduce` passed. Full-suite/catalogue checks remain coordinator-owned.
No failure is bypassed or repaired outside this packet.

Exploratory compiler results remain negative: ordinary system-allocator object
432 bytes; same-file allocator/ThinLTO experiment 420 bytes; separate allocator
435 bytes (retained). Raising `-inline-threshold=1000` still gave 435 bytes;
`-cold-callsite-threshold=1000` was rejected as an unknown LLVM argument. These
are candidate experiments, not inferred original build flags. The replay uses
none of those experimental LLVM options or ThinLTO.

This is a bounded complete-function **candidate**, not full type, helper,
vtable, exception metadata, ABI, whole-component or ELF identity. No gate or
coverage credit is requested. Next: resolve the concrete fork-name/drop vtables
and native build/inlining provenance before claiming raw body identity.
