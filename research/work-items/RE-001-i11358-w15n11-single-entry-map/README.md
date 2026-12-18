# RE-001 #11358 / #3929: single-entry metadata enum map validation

Worker 11, round 15. Component: storage / node-runtime deserialization.
Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All new Rust and replay code are independently authored MIT. Exact checkout
and coordinator commits are in selection.json. The dirty checkout retained
its branch and pre-existing untracked packet. No existing evidence, shared
source, registration or progress file was edited. No networking, target
execution, emulation, signing, cryptography or services were used.

This adds the first Rust control/ownership reconstruction found for the
complete **716-byte function `0x4e2a0f0..0x4e2a3bc`**. It validates a
single-entry object before handing its key/value to the indexed metadata
enum visitor. It covers table-layout validation, iterator consumption,
normal ownership transfer, error writes, and the locally handled unwinds.
The parser, error constructors, allocator and destructor internals remain
explicit helper boundaries. This is a full local contract, not a closed
native deserializer implementation or an ABI-equivalent replacement.

The earlier RE-009-indexed-artifact-content-codec-115 packet supplied Python
semantics and interpreted cases, explicitly stating that no Rust existed.
Those observations are prior work, not new findings credited here. Neither
current nor coordinator catalogue contained an overlapping registered window.
The coordinator README search found that prior packet alone for this address.
The Rust implementation, native LSDA-backed unwind contract, boundary
comparison matrix and fresh compiler negative comparison are new. No prior
worker packet is recreated, including the already-completed projection at
0x57c3920 that was rejected during selection.

## Configuration to state-load context

Three existing static verifiers passed again; the logs are preserved:

- `RE-012-node115-startup-join-input-sources/verify.py` traces
  `GossipConfigInner.chain` (+0x42) through the startup clone to future
  0x2ad7140 +0x959. The decoding thread input has a separate producer,
  the result of 0x2b67e50; this is not proof of how configuration is parsed.
- `RE-012-node115-joined-state-provenance/verify.py --target
  artifacts/node/115/hl-node` ties the successful joined result to the
  state-builder box from 0x3c13610, carried by the outer result at +0x30.
- `RE-012-node115-nonvalidator-mode2-startup-route/verify.py` proves CLI
  mode 2 reaches 0x2af0660, polls 0x2af45f0 and carries completed state at
  +0x380 through the metadata gate to engine builder 0x5a6bfb0. This route
  excludes the other arm's local-file loader 0x3c12800.

These are revalidated context, with the original normal-return, successful
join, ABI and aliasing assumptions. No new end-to-end startup claim is made.
The new replay independently checks the call edges from startup slot
0x64e7468 to 0x595aff0, then 0x50d9c50 -> 0x57c3920 -> 0x4d51ec0 ->
0x4e253d0 -> 0x57d3a40 -> the selected map validator -> 0x57c3d80.
This is the positional envelope's object-content route. It is reachable for
the accepted NodeMetadata variant; it also validates other variants before
the later typed projection rejects them. It does not establish which input
form a running node used. No authentication-related helper is examined.

## Native observations and Rust contract

Coordinates are ELF virtual addresses. evidence.json pins the full artifact,
the precise FDE, gap-free instructions, all direct/relocated calls, local
branch destinations, actual LSDA at 0x37c430, and focused route windows.
The raw GNU disassembly is native.txt. No comment seed establishes a boundary.
Names such as map, key and iterator are inferences from the existing codec
study; offsets, tests, arithmetic, stores and call ordering are observations.

The input descriptor supplies capacity, bucket pointer, length, control
pointer and mask at +0/+8/+16/+24/+32. Buckets have stride 104; each carries
three key words, 72 value bytes and an unused trailing word. The Rust safe
adapter uses separate entries and integer descriptor handles, never native
memory or forged pointers.

1. Before creating the iterator, a nonzero index mask is validated. MAX
   reaches panic location 0x649e8b8; values above MAX-17 reach 0x649ea60.
   Otherwise offset = `(8*mask+23) & ~15`, size = `mask+offset+17`, all
   wrapping u64. Nonzero size calls the deallocator with control-offset,
   size and flag 4 for size<16 (otherwise 0). Zero mask/size skips release.
2. Iterator begin/current/end use bucket stride 104. Cursor advances before
   testing key-capacity `1<<63`. Empty input or a first sentinel constructs
   invalid-value(Map), writes only output tag 7/error handle and drops the
   iterator. A consumed sentinel's value/key are not locally destroyed.
3. With a present first entry, absence of a second or a consumed second
   sentinel transfers the first key and all 72 value bytes to 0x57c3d80.
   The helper owns them on both normal return and unwind. Iterator cleanup
   follows; later buckets remain in the iterator when the second is sentinel.
4. A real second entry frees its nonzero-capacity key, drops its value,
   constructs invalid-value(Map), writes tag 7/error handle, drops the first
   value, frees its nonzero-capacity key, and finally drops the iterator.
   Bytes beyond the two error words stay unchanged. The first value/key
   remain owned until their individual drop calls are entered.
5. LSDA cleanup-only rows distinguish visitor failure (iterator only), empty
   diagnostic failure (iterator only), second-value drop or multi-entry
   diagnostic failure (first value, key, iterator), and first-value drop
   failure (key, iterator). The Rust guards reproduce these sequences and
   use a separate key owner so a panicking value drop still releases its key.

Release is assumed not to unwind, consistent with its call-site treatment;
synthetic allocator callbacks do not free anything. A helper that panics
while already unwinding reaches the native abort boundary; double panic,
unwinder ABI and helper-internal destruction are outside this safe model.
Layout overflow occurs before iterator ownership is established. Rust catches
only authored mock panics for tests; no captured instruction is executed.

## Validation and compiler comparison

`replay.py` takes no required arguments. It verifies the target digest,
precise frozen records and manifest, compiles map.rs with rustc 1.95.0,
runs six boundary/unwind unit tests and compares **1,152 cases** against an
independently expressed static decision table. comparison-00.tsv through
comparison-05.tsv retain every input, expected output and actual output,
including ordered callbacks. They are comparisons to static predicates,
not differential target executions. Mock enum results and diagnostic handles
are explicitly supplied helper outcomes, not recovered helper internals.

Controls cover empty/single/multiple entries, both sentinel positions,
zero/nonzero key capacities, wrapping cursors, layout mask limits, and
algebraically derived zero/tiny allocation sizes. Impossible descriptors
pin arithmetic branches only; they are not claimed as valid native inputs.
Injected panics cover error creation, either value drop and visitor transfer.
Eleven separately compiled semantic mutants must disagree with the same
matrix: mask limit, rounding, flags, zero-size release, sentinel, stride,
cursor, error tag, key/value transfer and drop order. mutations.json retains
first counterexamples. The 716 single-byte fingerprint controls check frozen
evidence integrity only, not semantic or instruction coverage.

A fresh complete-symbol comparison is retained in compiled-comparison.json:
**target 716 bytes versus Rust 1,179 bytes, unequal**. No masks, normalized
credit or transplantation are used. The safe callback ABI, RefCell guards,
helper calling convention, stack layout and compiler shape differ. This
negative result is intentionally retained; passing contract tests does not
close native code identity, helper/data/vtable/relocation or whole-ELF gaps.
The initial unremapped build result is also retained. Final builds explicitly
remap the dynamically determined repository root to `.`; no machine-specific
Cargo path or registry digest is used. There are no external Rust dependencies.
An initial Rust lifetime error was fixed by separating callback and local
borrow lifetimes before testing; no validation control was removed.

## Reproduce

Run from repository root, using installed tools (versions in tools.json):

```sh
python3 -B research/work-items/RE-001-i11358-w15n11-single-entry-map/replay.py
(cd research/work-items/RE-001-i11358-w15n11-single-entry-map && sha256sum -c MANIFEST.sha256)
```

Only authored executables run. Scratch stays inside the new packet and is
ignored. For isolation, copy only this packet's regular files, the two
hash-pinned parser files tools/fde_extents.py and tools/elf_index.py, and the
full-digest-checked target to a new root preserving relative paths. Run the
same no-argument replay there. No historical Git object is a replay input.
Python verifies the source hashes and exact fresh compiled body in both
absolute roots, independently of Cargo. Raw outputs are in replay.log and
isolated-replay.log. `--record` is evidence collection, never normal replay.

Doctor/verify passed before implementation. The three focused route checks
and make reproduce passed. Final doctor and verify passed. `make catalogue-check` failed on the
pre-existing stale research/catalogue/byte-coverage.json; it is unchanged
from HEAD and was not regenerated. Results are in validation.json
and repository-checks.log. The coordinator's sharded full suite is not rerun.
No shared catalogue repair, progress change or numerical credit is requested.

This is a bounded partial task result. Full config parsing, actual state
restoration, accepted production integration, native ABI, helper closure
and compiled equivalence remain open. Next: reconstruct the owned native
bucket/iterator representation and compiler helper boundaries sufficiently
to replace this safe adapter and resolve the retained extent mismatch.
