# RE-015 #3929: constant-gated assets records retain the last equal key

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: constants-to-assets consumer edge; provisional assets attribution is retained. The helper uses licensed Rust `Vec` machinery; no original private source/type name is claimed.
- Base: `32d4ba6fa` (`origin/main` at branch creation); previous worker commits `700cb2422`, `26d0c24ce`, `5685ac5c0` remain on their prior branches/main.
- New result: independently authored Rust reproduces the complete 461-byte helper `0x3d9adb0..0x3d9af7d` reached after the prior STATIC_CONFIG-gated collection transfer. Two source relocations resolve to the observed release slot; all resulting bytes match. No masks or target byte transplantation.
- Constants denominator remains **47 first-party windows / 36,372 bytes**. No gate, registry, existing source or prior evidence changes; this consumer helper is not added to that denominator.

## Question and overlap

The assets-chunk-transfer packet ended at unknown consumer `0x3cc5ab0`. This packet follows that consumer into `0x3d9adb0`: which equal-key payload survives, and what happens to the discarded nested allocation?

Latest-main work-item README searches found the consumer/helper only in that packet's outstanding questions. `git log --all` exposed all three prior worker packets; none reconstructs this helper. JSON coverage searches found `0x3d9adb0` in incoming-release-call lists, not as a compared body. The nearby insertion sorter `0x436cfe0` **already has** a rust-core comparison in `RE-002-node115-collections-monomorph-census` and `RE-002-node115-core-sort-link`; its byte coverage is not new here. The seed catalogue has no inferred address seeds. No reliance on seed proximity or literal attribution to infer function bounds.

## Observed caller and ownership edges

Original ELF virtual addresses and half-open extents; `observations.json` includes mapped file offsets, actual FDE/LSDA records, body digests, the complete helper instruction bytes/CFG, and compact caller instructions. Four bodies decode completely; only the helper is completely reconstructed.

1. In `0x44789d0..0x447946b`, `0x4478a23` loads GOT `0x64e0918`, whose RELATIVE relocation names STATIC_CONFIG `0x64f06c0` and initializer `0x17785f0`. Guard `+0x50` and name `+0x48` feed the previously proved name gate. The fast range arm subtracts 19 and compares unsigned against 8. Other gate arms remain in the prior assets-collection packet. The helper call at `0x4478a7e` produces the 48-byte records proved by assets-chunk-transfer. Its capacity/pointer/length triple is passed at `0x4478aa4` to `0x3cc5ab0`.
2. Consumer `0x3cc5ab0..0x3cc5bc3` skips sorting for length <2, calls `0x436cfe0` with insertion start 1 for lengths 2..20, and dispatches through a relocated large-sort slot for >=21. Both sorting returns join at `0x3cc5ad9`; call `0x3cc5adc` reaches the new helper. The small sorter calls dynamic `memcmp` with length 20 and shifts only on negative results: ascending order of the first 20 bytes. Large-sort internals and stability are not established here, so “last” means last in the helper's incoming order, not necessarily original collection order.
3. After deduplication, the consumer reloads length and compares it with 64. Counts >64 go to `0x3895120`; counts <=64 go to `0x4566240`. Those implementations and the enclosing result's type remain outside this packet. The threshold is applied to the **deduplicated** count.
4. Complete helper `0x3d9adb0..0x3d9af7d` returns immediately for length <2. It compares record bytes 0..15 plus 16..19 using SIMD equality; bytes 20..23 are padding, not part of the key. Record stride is 48. For equal adjacent keys, it swaps all 48 bytes so the later payload occupies the retained slot, then releases the displaced earlier payload if its capacity at +24 is nonzero. Size is `capacity * 72`, pointer is +32, and the third argument is zero. A later non-equal record is moved into the compacted prefix; the next equality check uses the last retained key. Finally length at header +16 is reduced. Outer pointer/capacity remain unchanged. Nonadjacent equal keys are not coalesced by this helper alone.
5. Both the first duplicate's direct GOT call and subsequent duplicates' cached register call bind to slot `0x64df4a0`, RELATIVE target `0x635de30`. The body has no LSDA. Callee internals and allocation-library identity are not newly proved; the independently named `release_payload` is an explicit external dependency, with a no-unwind contract.

## Independent implementation and full-body comparison

`helper.rs` is MIT, independently authored from these observations: a C-layout 20-byte key plus three-word payload, an explicit payload destructor, and `Vec::dedup_by` with a swap on equality. The inferred field names describe observed roles, not recovered private declarations. Rust sysroot code remains under its existing MIT/Apache-2.0 terms. There are no external crates or Cargo dependency graph to invent; direct `rustc` uses the pinned sysroot.

`replay.py` builds two fresh objects with rustc `1.95.0 (59807616e 2026-04-14)`, edition 2021, `opt-level=3`, `panic=abort`, `overflow-checks=off`, `--crate-type=lib --emit=obj`. It extracts `.text.retain_last_in_run` and its actual ELF relocations. Objects are identical. Both source and target complete extents are 461 bytes; **453/461 raw bytes match**. Only offsets 204..207 and 224..227 differ. Each has an emitted `R_X86_64_GOTPCREL` for `release_payload`, addend -4. Resolving `S + A - P` with slot `S=0x64df4a0` and the original helper placement gives **461/461 equal bytes**. No operand is masked; the resolved-body digest equals the complete FDE body digest. No synthetic instructions or original bytes enter the source build.

The ordinary replay authenticates the ELF before parsing, checks the caller instructions/relocations and all local helper branch destinations, compares the entire built body, checks snapshot agreement, and runs only the newly built Rust tests. It never executes or emulates the captured ELF.

## Tests, controls and reproduction

From repository root, without arguments or network:

```sh
python3 -B research/work-items/RE-015-i3929-constants-ownership-assets-dedup/replay.py
(cd research/work-items/RE-015-i3929-constants-ownership-assets-dedup && sha256sum -c MANIFEST.sha256)
```

Ordinary replay writes temporary builds only under ignored `work/`, removing them afterward; it never rewrites tracked files. `--record` is an authoring-only snapshot mode. Python/Capstone versions and exact build flags are recorded in `observations.json`.

`tests.rs` runs **3,495 cases**: every ternary key sequence through length 7 (including unsorted recurring keys), each bit of all 20 key bytes, and length boundaries 0/1/2/19/20/21/63/64/65/127/256 with several run lengths. The independent oracle chooses run-end indices. It checks retained key, payload identity/capacity/length, unchanged outer allocation, release order/size/flags, and exactly-once releases after final drop. Zero-capacity payloads cause no call. Nested pointers are opaque test identities, never dereferenced; real allocator execution is not claimed.

A separately compiled wrong implementation that keeps the first element fails that oracle. Fifteen one-bit mutations spanning the complete target body, including both relocation operands, fail equality; two deliberately wrong release-slot bindings fail too. Boundary lengths test the helper, not execution of the consumer's sort/64-way dispatch. No malformed allocation, invalid Rust enum, or unwind behavior is invented as a supported input.

`make doctor`, `make verify`, and `make -j2 reproduce` passed; verbose logs are under `work/worker45-round5/`. Initial replay rejected a mistyped caller operand (`shr` instead of the observed `lea ecx,[rax-0x13]`); focused original disassembly corrected the transcription before the successful snapshot and ordinary replay. No target mismatch was bypassed. Full suite/catalogue are coordinator-owned. `offline.log` preserves focused output and final synchronization/check commands.

## Remaining gaps

This is one complete helper comparison and a concrete constant-to-consumer continuation, not full constants/asset/node identity. Original type names, caller ownership, sorting stability for large arrays, the 64-record representation switch, producer leaf `0x3914880`, release-function behavior, allocator/unwind integration and whole-ELF closure remain open. Valid allocation and unique nested ownership are preconditions. No new acceptance gate requested.

Next bounded question: establish the representation produced by `0x3895120` versus `0x4566240` after the distinct-key count crosses 64, retaining the already proved helper and denominator.
