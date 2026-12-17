# RE-001 #3914: rebuild the token pair and event triple encoders

- Component: l1-shared; bounded compiler comparison of token/event ID preimage serialization.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source/reference checkout: `8c8afa0b9`; latest-main overlap reviewed through `ca73f2956`.
- Status: two full-FDE relocation-qualified comparisons, three retained extent mismatches. No full identity or gate request.
- Authored files exclusively in this packet. MIT Rust probe; existing licensed vendored dependencies retain their licenses. No captured executable was run.

## Missing proof resolved

The prior `RE-005-node115-event-context-id` packet established the unsigned triple preimage and `RE-010-node115-l1-shared-hash-byte-matches` compared its digest wrapper, but left the serializer uncompiled. This packet produces the **complete 327-byte serializer at `0x41d4eb0..0x41d4ff7`** from the ordinary `(u64,u64,u64)` Serde implementation and named MessagePack writer. All 295 non-relocation bytes match; the remaining 32 bytes are eight actual compiler relocation operands. Every call operand is resolved in the target, including allocator slots. This is compiler evidence for the previously established argument shape, error branches and cleanup instructions, beyond wire-byte examples.

The 316-byte unsigned tuple-element helper also reproduces, with 300 non-relocation bytes equal. It is **already catalogued** as `node115-w20-rmp-serde-a-41d2670`, so it earns no new coverage here. These serializers are rmp-serde dependency monomorphizations, not 643 new first-party bytes.

The resumed token-pair experiment is retained honestly: 313 versus 305 bytes. Its independently authored TokenSpec serializer is 357 versus 340 bytes, and tuple-end is 1,444 versus 489. Their source bytes and full extents are preserved without padding, truncation, or shifted-byte normalization. Existing catalogue entries already cover TokenSpec (`node115-i3912-ser-rmp0814-3c453f0`) and tuple-end (`node115-w4-thinlto-vendored-crates-41d3f60`); this probe does not replace those successes with its failures. The new proof is the event triple and its connected call operands.

## Observations, provenance and boundaries

`check.py` authenticates the complete ELF, reads actual `.eh_frame` FDE extents using existing tools, decodes every instruction in five bounded functions with Capstone, and checks that their direct internal branches land on instruction boundaries. `observations.asm` preserves these bounded original instructions, including cleanup paths. `records.json` stores full-body target/source digests, compiler-produced source hex, real ELF relocations, local branch edges, target calls and bounded caller xrefs. Addresses are linked ELF VAs, not file offsets or Ghidra rebases. There was no whole-program analysis.

The event writer sets named mode, writes array length 3, loads offsets 0, 8 and 16, calls `0x41d2670` in that order, checks each result, then calls `0x41d3f60`. Its caller is the digest FDE at `0x38d3100`; token pair is reached from `0x38d2ce0`. These two caller xrefs are decoded afresh, not asserted from a comment seed. The token pair writes length 2 and calls TokenSpec before its unsigned index. Semantic names come from the earlier token/event packets and call chains; the machine-code observations are the offsets, constants and calls.

The exact event relocation offsets are 64, 138, 164, 190, 210, 274, 315 and 323 (four bytes each). Targets are array header `0x3d50270`, three unsigned-element calls `0x41d2670`, tuple end `0x41d3f60`, two allocator references through slot `0x64df4a0` resolving by ELF RELATIVE relocation to `0x635de30`, and `_Unwind_Resume@plt` at `0x63f0a50`. The unsigned-element relocations are at 70, 141, 180 and 214 and reach array header, uint writer `0x3d517e0`, allocator, uint writer. No immediates, branches, stack offsets or opcodes are masked. The dependency function bodies behind those destinations are not all revalidated here.

`research/catalogue/seed-candidates.json` has an empty items array on this base. Catalogue overlap was checked by actual ranges, not seed counts. Latest main adds an unrelated shared-state sweep-selection packet and does not supersede this encoding comparison.

## Reproduce

From the repository root on Linux x86-64:

```sh
make doctor verify > work/worker40-doctor-verify.log 2>&1
python3 research/work-items/RE-001-i3914-l1-shared-rebuild-token-pair/check.py
bash research/work-items/RE-001-i3914-l1-shared-rebuild-token-pair/replay.sh
make reproduce > work/worker40-final-reproduce.log 2>&1
```

The replay script builds only the authored probe and licensed dependencies, offline and locked, with at most two jobs. Compiler: rustc 1.95.0 (`59807616e`, LLVM 22.1.2), edition 2021, opt-level 3, ThinLTO, overflow checks, default codegen-unit setting, `-C save-temps`. Python 3.12.3, Capstone 5.0.7, pyelftools 0.33. Dependencies and local vendor paths are explicit in Cargo.toml/Cargo.lock; no dependency download or source changes are required. Exact original compiler flags and fork identity remain unknown. `TOKEN_PAIR_TARGET_DIR` selects an isolated output directory.

Two separate build directories (`work/worker40-final-a`, `work/worker40-final-b`) reproduced all five extracted candidate bodies and relocation records identically. The first survived the interrupted controller; the second was built during this continuation. `check.py --objects DIR` checks any replay against stored raw records. Default checking needs no build. `--write --objects DIR` regenerates the records and disassembly from real compiler output, never target bytes as candidate code.

The Rust tests check 104 prior token encoding fixtures (full expected bytes where stored; length otherwise), compact-vs-named negative cases, every failing writer byte and exact-length success for a UTF-8/uint boundary case, and 1,000 triples spanning unsigned width boundaries through `u64::MAX`. These are reconstruction tests, not differential execution of the captured node. Six comparator controls reject opcode corruption, missing relocation, extended source, wrong FDE end, wrong callee attribution, and wrong target digest.

## Results and limitations

See `validation.txt` for exact outcomes. Explicit denominator: five selected full FDEs; zero raw-equal, two relocation-qualified, three unequal extents. The two qualified bodies total 643 bytes, 595 raw-equal and 48 relocation bytes. The existing unsigned-element window must not be double-counted. No whole-component denominator is claimed.

`initial-mismatch.json` preserves the earlier interrupted single-crate 534-byte failure. Its historical source variant was not retained, so that one result is not independently rebuildable; the final three failures are fully replayable. The initial resumed verifier also encountered an imported slot in tuple-end; it now records that slot as imported and explicitly unclosed, rather than pretending it is a local RELATIVE relocation.

The probe includes generic digest calls to retain the serialization monomorphizations under ThinLTO; no hashing, digest truncation, ID registry behavior or signing claim is made. The explicit no-inline TokenSpec boundary is an experimental build constraint, not recovered original source. The tuple-end failure leaves this build without complete helper equivalence despite the event wrapper match. No unwind-table, allocator, imported-call runtime, vtable/data or whole-ELF equivalence is established. Full suite and shared catalogue changes remain coordinator-owned.

Next question: reconcile this locked build with the existing 489-byte tuple-end reconstruction, then test whether that dependency context removes the token-pair extent difference without changing established payload semantics.
