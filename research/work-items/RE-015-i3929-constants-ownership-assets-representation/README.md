# RE-015 #3929: constant-gated collection chooses deque or tree

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea` (`refs/remotes/coordinator/w10`). New files only; MIT authorship.
- Component: existing STATIC_CONFIG-to-assets consumer chain. Assets remains provisional research allocation, not a recovered private crate name.
- Result: complete wrapper control/data and cleanup model, with external helper contracts. **Unmatched Rust candidate: 274 bytes versus 275 target bytes.** No gate or denominator changes. Current catalogue constants baseline is 50 windows / 37,372 bytes; this packet adds no registered window. Historical packets' smaller counts are not substituted for this baseline.

## Question and overlap

What representation does the constant-gated collection wrapper return after deduplication, and who owns the transferred allocation on failure?

The assets-dedup packet establishes sorting, deduplication and the threshold, but explicitly leaves both representation callees and the result type unresolved. The caller and helper addresses were searched in work-item READMEs and the window shards. `0x3895120` and `0x4566240` already have complete linked comparisons, identifying layout-equivalent BTreeMap FromIterator and VecDeque shrink_to instantiations. We revalidate those bytes and claim no new dependency coverage. No registered wrapper body at `0x3cc5ab0` was found. The seed catalogue has no inferred address seeds; constants catalogue scope is `global_constants/*`.

Previous worker commit `8ad470fc968502ad9bfd763ab9f736dbe2a52b34` remains readable in Git, though its assets-filter-next directory is absent from this snapshot. Its prior raw evidence was not altered. Its upstream iterator work is separate from this downstream wrapper. A bounded search accidentally printed a minified coverage JSON; discovery was changed to parsed records, with no such dump retained here.

## Original evidence

Addresses are original ELF virtual addresses; ranges are half-open. `observations.json` includes section-derived file offsets, actual FDE and LSDA identities, hashes of all four inspected bodies, the complete 275-byte wrapper instructions/CFG, compact caller instructions, and the candidate's disassembly and relocations. All four bodies decode to their complete FDE extents:

| Role | Range |
| --- | --- |
| Constant consumer/caller | `0x44789d0..0x447946b` |
| New wrapper model | `0x3cc5ab0..0x3cc5bc3` |
| Existing tree collector | `0x3895120..0x3895294` |
| Existing deque shrink | `0x4566240..0x45663b8` |

The existing `0x4478a23` load resolves through `0x64e0918 -> 0x64f06c0 (STATIC_CONFIG) -> 0x17785f0`; both data edges are RELATIVE relocations. The prior collection packet proves the gate and record production. This packet verifies the caller's `0x4478aa4 -> 0x3cc5ab0` call and reads of all four result words, rather than re-claiming the name predicate.

The wrapper receives output in RDI and a capacity/pointer/length header in RSI. It sorts for input length >=2 (small sorter for 2..20, relocated large-sort call for >=21), calls dedup, then reloads all three header fields. New proof:

1. Post-dedup length >64 constructs a four-word owning iterator `[pointer, pointer, capacity, pointer + 48*length]`. It calls the existing tree collector with output at result+8. Only after successful return it writes `0x8000000000000000` to result word 0. The three remaining words are the collector's output; original domain key/value names are not recovered.
2. Length <=64 constructs `[capacity, pointer, 0, length]`, passes minimum capacity **0** to the existing deque shrink helper, then copies all 32 resulting bytes to the caller. The zero is the deque head. This includes empty and exactly 64 records. Capacity and pointer can change inside shrink; the wrapper copies their resulting values, not the original header.
3. Caller `0x4478acc` negates result word 0 and tests signed overflow. Exactly `1<<63` selects the tree branch; the other branch writes iterator tag 2 at `0x4478f57`, then carries the four deque words into its iteration state. Thus the sentinel is a representation discriminator, not an error result inferred from its high bit. The tree arm derives tag 0/1 from its first payload word; complete iteration of either representation remains outside this packet.
4. Actual LSDA at `0x2ff070` assigns dedup and large-sort call ranges to landing pad `0x3cc5bb0`, which calls input cleanup `0x3cf8bd0` then `_Unwind_Resume`. Shrink's range maps to `0x3cc5b9b`, which cleans the temporary deque through `0x3cfd330` then resumes. The tree-collector call range has no local landing pad: ownership has transferred. Small-sort has no call-site entry; the model uses a non-unwinding contract there. Cleanup-helper internals are not reconstructed here.

## Implementation, comparison and controls

`helper.rs` independently models the complete wrapper with explicit C-layout headers, external helper calls, and ownership guards. It does not reimplement B-tree or deque algorithms. Helpers represent established calls, not arbitrary missing application behavior. No target instructions or target bytes enter the build. Pointer-sized integers express observed layout; valid disjoint output, valid producer-created input allocation, and nonoverflowing 48-byte ranges are preconditions. The model's wrapping arithmetic expresses machine arithmetic and does not authorize malformed pointers.

Replay builds two objects using rustc `1.95.0 (59807616e 2026-04-14)`, edition 2021, `opt-level=3`, `panic=unwind`, direct library object emission and the pinned sysroot; no third-party crates or fabricated Cargo graph. The objects match each other. Full source extent is 274, target FDE extent 275: **extent mismatch**, with no aligned equality score, truncation, padding or operand masks. Actual source relocation symbols/addends/types and both body digests are retained. External call lowering, stack layout and ordering differ. Helper and exception-table integration are not linked identity claims.

Three serial Rust tests cover 55 input/post-dedup length pairs including 0/1/2, 20/21, 63/64/65, 128 and 200; all result words and call order are checked. Four synthetic unwind points (large-sort, dedup, shrink, tree collection) check which local cleanup runs and that output remains untouched before a failing helper returns. Seven discriminator values include both neighbors of the sentinel. These are tests of independently authored code, not target execution. A deliberately incorrect `>=64` candidate fails the boundary oracle. The complete static instruction snapshot rejects 275 one-bit byte mutations and shortened/extended extents (two controls). These are checker-sensitivity controls, not proof of arbitrary corruption detection.

## Replay and verification

Run from repository root with no arguments:

```sh
python3 -B research/work-items/RE-015-i3929-constants-ownership-assets-representation/replay.py
(cd research/work-items/RE-015-i3929-constants-ownership-assets-representation && sha256sum -c MANIFEST.sha256)
git diff --check
```

Python 3.12, Capstone x86-64 detail mode, pyelftools, repository `fde_extents` and LSDA parser. The parser source hashes are recorded. Full target digest is checked before parsing. Temporary builds live under ignored `work/` and are removed. `--record` is authoring-only; ordinary replay checks exact observations. Test elapsed-time text is normalized to `<elapsed>`; no binary bytes are normalized.

`make doctor verify` ran with verbose output under `work/worker45/doctor-verify.log`. Doctor completed; artifact hashes/signatures and 39 imported files verified. **Repository verification failed** at `verify_packets: Packet file digest mismatch: src/clearinghouse/src/margin_tiers.rs` (make exit 2). This pre-existing unrelated mismatch was not modified or bypassed. Doctor also reports missing Rust 1.94.1 and Ghidra; the focused work uses available Rust 1.95.0 and static parsers. `make -j2 reproduce` passed (log `work/worker45/reproduce-final.log`). Focused replay, manifest and diff checks passed; compact results are in `offline.log`. Full suite/catalogue remain coordinator-owned.

During authoring an initial assumption that small-sort had the same LSDA cleanup as large-sort was rejected by the target's table and corrected. An exact snapshot comparison also encountered variable Rust test elapsed-time text; only that reporting field is now normalized. Neither failure was ignored. All commands used the supplied controller; no captured binary, network, services or other agents were used.

## Remaining gaps

This resolves the result representation and ownership transition of one constant-fed consumer, not whole-component identity. Original Rust enum/type names, original sort stability, helper internals, target unwind execution, allocation failures inside helpers, the surrounding caller's complete iterator lifecycle and compiler/linker identity remain open. No acceptance gate is requested. Next bounded question: recover the caller's deque/tree iteration and drop paths from `0x4478fa5`, checking how the same 48-byte records are consumed under both representations.
