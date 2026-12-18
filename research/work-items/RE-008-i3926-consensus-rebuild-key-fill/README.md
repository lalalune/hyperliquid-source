# RE-008 #3926: complete native history key-fill reconstruction

Component: consensus execution-history projection. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference snapshot: `75ac873a2a21732445f18a81b10253ae1b1e398e`.
Independent MIT Rust; only this new packet changes. Static target reads and
execution of authored Rust tests only. No captured execution or gate request.

## New result and overlap

The complete function **0x2506ac0..0x2506b50 (144 bytes)** now has a fresh
compiler-produced comparison: **137/144 raw-equal bytes, 136/136 equal bytes
outside the two real relocation fields, 144/144 equal bytes after relocation
resolution**. There are no arbitrary masks or transplanted bytes.

The earlier history-nested-key-projection packet established the normal key
copy loop but supplied no full compiler comparison or unwind length-commit
recovery. This packet adds both. The info-api ownership-key-collector concerns
a different collector, 0x22bdb00. The execution-row comparator and full-members
packets cover other functions and are unchanged. Parsed byte-window root and
shards contain no registered 0x2506ac0 comparison at the reference snapshot.
The iterator at 0x2387b20 already has dependency evidence; no new credit is
claimed for it. `focused-records.json` pins its exact registry record and the
empty address-seed record, without pinning changing whole registries.

## Observations and ABI inference

Coordinates are original ELF VAs mapped through PT_LOAD. Replay authenticates
the full target, checks the actual .eh_frame FDE and CIE offsets, decodes all
144 bytes, and checks every local branch destination. `original.tsv` is the
complete compact disassembly. `observations.json` retains body hashes, CFG,
source relocations, target calls and FDE augmentation bytes.

The direct xref **0x22bae2d -> 0x2506ac0**, in the complete 510-byte FDE at
0x22bad90, connects this helper to the established nested history key projector.
This is a focused ownership xref, not an exhaustive caller census. Existing
producer evidence connects that projector to state+0xf08 and history row+8.
The helper itself is a generic collection operation, not a new protocol rule.

The first argument is copied as 72 bytes onto the stack. The second argument
supplies a length-word pointer at +0, initial count at +8, and output pointer
at +16. The write cursor begins at base + 20*count. Each successful iterator
call copies all twenty bytes (four-byte tail followed by sixteen-byte prefix),
increments count, and advances the cursor twenty bytes. Exhaustion stores the
final count through the saved length pointer. The exceptional tail at
**0x2506b45** performs the same store before resuming unwinding. Thus partial
progress is committed on unwind, not only on successful exhaustion.

`candidate.rs` uses a borrowed BTreeSet iterator copy, an explicit length guard,
and nonoverlapping key copies. The `ManuallyDrop` input guard prevents a second
stale-count store when transferring its fields into the local guard. These are
independently chosen source structures that reproduce the observed code, not
claims to original source spelling or private type names.

Safety premises: initialized valid iterator, exclusive live output allocation
with space for the initial prefix and all remaining keys, no overlap with keys
or the length word, and nonoverflowing count/pointer arithmetic. Native invalid
pointers are not given invented error behavior and are never exercised.

## Compiler, relocations and remaining closure

Pinned Rust 1.95.0, edition 2021, crate-type lib, opt-level 3, codegen-units 1,
normal unwind semantics, `--emit=obj`; scratch source paths remap to /evidence.
Two separate builds produce identical complete objects. `rebuilt.hex` is fresh
unlinked compiler output, not input to compilation. No Cargo dependencies or
new crate registry are introduced; core/alloc/std come from pinned rustc.

| Field | Actual ELF relocation | Binding |
| --- | --- | --- |
| +0x54 | R_X86_64_PLT32, addend -4 | next_key -> 0x2387b20 |
| +0x8c | R_X86_64_PLT32, addend -4 | _Unwind_Resume -> 0x63f0a50 |

Replay requires zero unlinked fields and applies S+A-P. It verifies both native
calls and the unwind PLT jump through **0x64ee178**, whose actual JUMP_SLOT
symbol is `_Unwind_Resume`. No other body data references or relocations occur.

The freshly compiled `next_key` helper is **511 bytes versus native 534 bytes**:
complete extent mismatch, preserved with both hashes and all source relocations.
This wrapper's conditional body parity does not close that helper gap. The
existing 534-byte native iterator record is checked independently but is not
silently substituted for this build's helper. Allocation, iterator ABI across
compiler versions, panic-data bindings, full LSDA/CFI equivalence, transitive
callee identity and whole-node identity remain open. FDE augmentation is pinned;
no exception-table equivalence is asserted merely from the matching cleanup tail.

## Tests, corruption controls and replay

From repository root, with no required arguments or network:

```sh
python3 research/work-items/RE-008-i3926-consensus-rebuild-key-fill/replay.py
python3 -O research/work-items/RE-008-i3926-consensus-rebuild-key-fill/replay.py
```

Requires installed Rust 1.95.0, Python 3, Capstone and pyelftools. Builds are
sequential and Rust tests use one thread. Temporary output stays under work/.
Replay validates MANIFEST.sha256 before reading/building the packet. It checks
fresh source/object/report hashes rather than any machine-specific Cargo path.

Three tests pass at opt-level 0 and 3. They cover lengths
0/1/2/10/11/12/20/21/22/64/65/128/256/1024, unconsumed/half-consumed/exhausted
iterators, output prefixes 0/1/7, unchanged input cursors, sentinel prefix/suffix,
and every one of twenty key bytes at values 0/1/127/128/255. The unwind test
injects a panic in the authored iterator wrapper after each of 0..22 completed
copies and requires the exact partial length and untouched remainder. Injection
exists only in cfg(test); production body comparison uses the real std iterator.
This tests the reconstruction's cleanup, not captured exception execution.

Controls reject 144 single-byte resolved-body mutations, two wrong call bindings,
and shorter/longer source extents. Three separately compiled Rust mutants
(omit length commit, erase twentieth byte, omit count increment) must fail Rust
assertions with exit 101; crashes do not count. Initial authoring experiments
are retained in `authoring.txt`, including nonmatching candidates and a compiler
borrow error. No failed candidate receives identity credit.

The complete replay also ran from two different absolute checkout roots, each
containing only this packet and a hard-linked authenticated target. Python
compared packet contents and observed reports independently of crate hashes.
See `validation.txt` for exact commands/results. No historical Git object or
shared source crate is required for replay.

## Repository verification and next question

`make doctor` passed. `make verify` failed on the pre-existing packet mismatch
for `src/node115-base/src/l1_map.rs`; no bypass or unrelated edit was made.
`make reproduce` passed. Full-suite/catalogue checks belong to the coordinator.
No registry, source crate, generated progress or acceptance gate changes.

Next: reproduce and bind the concrete 534-byte iterator specialization and its
panic data, then compare LSDA/CFI before treating this fill function as a linked
native implementation rather than a conditional complete-body match.
