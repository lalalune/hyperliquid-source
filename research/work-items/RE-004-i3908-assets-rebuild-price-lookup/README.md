# RE-004 #3908: complete native token price lookup

- Assets; Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2` (coordinator/w13).
- New comparison: complete FDE `[0x3c48800,0x3c48912)`, 274 bytes; ELF VAs,
  file offset `0x3c47800`. Independently authored MIT Rust, no transplanted code.
- No overlapping registered window on the inspected reference. Existing
  `RE-010-node115-reserve-vote-text` identifies this lookup and interprets it
  within a larger operation, but does not supply this complete compiled Rust
  comparison. The earlier clamped-token caller is not reconstructed again.
- No existing registered source is modified. Dependencies were inspected first:
  the existing map representation, compiler standard library, and the three
  static-analysis Python modules pinned in `inputs.json`. Focused component,
  seed and existing search-window records are retained there, not whole registries.

## New result and static observations

`candidate.rs::price_lookup` matches **266/266 non-relocation bytes** and
**267/274 raw bytes**, including the complete prologue, tree traversal, ring
result handling, fallback dispatch and epilogue. One relocation byte happens
also to equal zero; it is not additional qualified coverage.

| Operand offset | Compiler relocation | Target destination |
| --- | --- | --- |
| 188 | PLT32, addend -4, `VecDeque::binary_search_by` | `0x45547e0` |
| 252 | GOTPCREL, addend -4, fallback hook | slot `0x64e7168` -> `0x3c49360` |

Only those two four-byte operands are masked. Replay checks their target
relative displacements, actual object relocation kinds, addends and symbol
roles, and the authenticated ELF's RELATIVE addend for the fallback slot.
The compiler-generated ring search equals all **289/289 raw target bytes**
(`[0x45547e0,0x4554901)`). That function is already registered to foundation;
this is helper-closure validation, not a new first-party assets window.

Observed input ABI: metadata pointer RDI, unsigned token RSI, u64 return RAX.
The map is at metadata `+0x288`. Its ring form uses capacity/pointer/head/length
words; the tree form uses niche `0x8000000000000000`, root and height. Tree
nodes hold keys at `+8`, u64 values at `+0x60`, length u16 at `+0xba`, children
at `+0xc0`. Ring elements have 16-byte stride. The source uses real standard
library containers, not unsafe manually patched layouts.

A present zero is returned unchanged. Only absence invokes fallback, preserving
metadata and token arguments. This matters before price/decimal scaling: zero
must not silently acquire the default price parameter. The actual fallback
is FDE `[0x3c49360,0x3c49433)`; its body hash and destination are retained, but
its implementation is outside this packet. `fallback` in the candidate is
explicitly an **ABI test hook**, returning a synthetic token-dependent witness;
it is not an implementation of the target's default-price calculation.

The native caller's 71 decoded instructions and all internal branch edges are
retained in `observations.json`. The complete .text direct-call scan found no
validated direct callers. ELF relocation slot `0x64e6c00` points here; focused
instruction decoding verifies calls at `0x28d7c04`, `0x5396ca4`, `0x53a1ac4`
inside the three reserve-vote handler FDEs. These establish consumer context;
this is not an exhaustive indirect-xref census or recovery of those handlers.
Original source names and `Prices`/`Meta` names remain inferred.

## Reproduce

From repository root, offline Linux x86-64:

```sh
python3 -B research/work-items/RE-004-i3908-assets-rebuild-price-lookup/replay.py
(cd research/work-items/RE-004-i3908-assets-rebuild-price-lookup && sha256sum -c MANIFEST.sha256)
```

Requirements: rustc 1.95.0 (`59807616e`, 2026-04-14), Python 3.12, Capstone
5.0.7, pyelftools 0.33, GNU ar. No Cargo dependency graph, downloads, target
execution or network access. Builds run sequentially. Rust flags: edition 2024,
opt-level 3, overflow-checks yes, codegen-units 16, default unwind and target.
The codegen-unit count reproduces the separate standard-library search body;
it is an experimentally sufficient setting, not recovered original build flags.
Two fresh build directories must produce identical function bytes and relocation
records. Only newly authored Rust and its compiler dependencies are executed.

2,096 deterministic fixtures compare compiled Rust, a dictionary oracle, and
static interpretation of the original lookup **and original ring search**.
Cases cover empty/singleton maps, zero/one/u64-max values, keys at unsigned
extremes, each key and neighboring gaps, ring heads 0/1/last (including wrap),
leaf trees and valid one-level trees with seven separators and 7/11 keys per
child. Native BTreeMap may choose a different valid internal shape; both are
checked against the same logical rows. The fallback boundary is hooked on both
sides; the interpreter checks exact argument preservation and invocation count.

Controls reject all 548 single-bit-per-byte mutations across both complete
caller bodies, 289 helper mutations, shifted bounds and an omitted relocation.
The present-zero and absent-key witnesses distinguish zero-as-missing and
missing-as-zero substitutions. Corrupt raw Rust container memory is not executed.
Assumptions are valid allocated metadata, sorted unique ring keys and valid
container invariants. Compiler/standard-library ABI compatibility is bounded to
this pinned build; the checks are not an ABI guarantee for other compilers.

## Verification and remaining gaps

See `checks.txt`. Root replay and an isolated absolute-path replay (only this
packet, the three pinned Python sources, and the authenticated artifact) produce
identical JSON. `make doctor verify`, `make reproduce`, manifest validation and
`git diff --check` passed. Full test shards/catalogue are coordinator-owned.

Preserved development negatives: one codegen unit inlined the search (larger
caller); an explicit internal search boundary produced a 281-byte caller;
a separate rlib produced 275 bytes with an indirect call. A never-inline wrapper
could match caller bytes but introduced a five-byte helper wrapper: it was
removed by making the authored search wrapper inline. The final direct call
is checked against the actual raw-equal standard-library helper. Initial harness
errors were an unset shell packet variable, a usize/u64 test-hook mismatch,
and an unapplied ELF slot relocation in interpreter memory; all were corrected
before the final runs. No failed control was disabled.

This closes the previously missing compiled comparison for one complete lookup.
It does not establish fallback body identity, caller closure, panic/unwind data
identity, original source recovery, full assets identity or whole-ELF identity.
No gate or shared-registry changes requested. Next: bind the fallback's existing
recovery to this caller with its real metadata inputs, retaining the zero versus
missing distinction and proving the entire call chain.
