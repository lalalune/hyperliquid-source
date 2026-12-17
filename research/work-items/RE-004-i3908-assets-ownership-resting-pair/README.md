# RE-004 #3908: side-pair lookup behind the quantity adapter

- Component: assets conversion adapters, with a cross-component map dependency.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base/reference revisions and tool versions: `verification.log`.
- New authored Rust/Python/docs: MIT. Static observations and an independent implementation candidate; **compiled identity remains unmatched**. No gate changes.

## New result and scope

This reconstructs the previously unimplemented complete helper at
`[0x4483860,0x448391d)` (189 bytes, 62 instructions), called through slot
`0x64e8ba0` by the size-limit closure at `0x2ef3f00`. The earlier
`RE-004-i3908-b4-order-and-position-values` explicitly leaves this helper as a
stand-in. The previous ownership packets concern `0x2f0f3b0`; none implements
this helper. The other conversion adapter `0x2ed5b30` calls the size-limit
closure, establishing relevance to this worker's adapter scope. The asset
catalogue and seed records, all-branch commit history, existing source and
registered windows were checked before selection. No source-module ownership
of the entire calling adapter is inferred.

The complete helper takes an owner, a 20-byte user-key pointer, an asset u64
and a side byte. It returns two u64 words in RAX/RDX. `pair.rs` reconstructs
the lookup and selection, leaving three explicitly named dependency calls.
The independent tests include their call order/arguments through recording
stand-ins. These stand-ins do not reconstruct the hash table or its hasher.

## Binary observations

All addresses are original ELF VAs. Target text file offsets are VA−0x1000;
replay uses section headers for data. Actual FDE/CIE/LSDA coordinates, full-body
SHA-256, every local branch and all four calls are in `observations.json`.
`target.asm` retains original instruction bytes for the entire helper plus the
bounded caller range `0x2ef3f85..0x2ef4019`. No broad dump or masks are used.

1. `0x4483871` calls `0x47171f0` with the original owner/user arguments. A
   null return produces `(0,0)` without reading the returned map.
2. The map's qword `+0x10` is its observed entry count. Zero returns `(0,0)`.
   One loads the entry pointer at `+8` and compares the entry's key at `+0x40`
   directly with the asset. A mismatch returns zero; a hit selects index zero.
   Neither path calls the hash or probe helpers.
3. For count >1, `0x44838b3` calls `0x47172c0` with map words `+0x38`, `+0x40`
   and the original asset. Its return and a pointer to the saved asset are
   passed with the map pointer to `0x3ed2d10` at `0x44838c4`.
4. Probe result bit 0 of AL admits RDX as an index. A missing result returns
   zero. The admitted index must be strictly less than the **saved pre-call
   count**; equality or greater goes to the bounds diagnostic. Only after this
   check does a null entry pointer return zero.
5. Entry stride is 72 (`index*9*8`). The helper zero-extends the low side byte
   and returns entry words at `+8+8*side` and `+24+8*side`. For side 0 these
   are `+8,+24`; for side 1, `+16,+32`. There is no local side-domain check.
6. The caller resolves `0x64e8ba0` to this exact FDE. Its `0x2ef3fed` subtracts
   RDX, the **second** returned quantity, from the position magnitude. The
   earlier packet established that caller's sign/side admission; this packet
   supplies the missing dependency's row and word selection.

The bound diagnostic passes Location `0x6493b30` and calls through
`0x64df620 -> 0x1680cbf`. Its relocated filename is
`/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs`, line 762, column 26.
This is a path embedded in the captured ELF, not local runtime state. It
supports attribution of the indexed bound check to vendored IndexMap code;
it does not prove all helpers or the outer function belong to that dependency.
Other field/business names remain inferred. Unread map/entry words are opaque;
the candidate's `capacity` field is only an unused layout placeholder.

## Implementation, comparison and controls

`pair.rs` is independently authored Rust with explicit observed offsets, a
72-byte entry, the complete lookup branch structure and two returned words.
It assumes valid live records, stable dependency reads and side in `{0,1}`.
It does not copy unlicensed source, emit assembly, link captured bytes or
execute/emulate the captured binary. No Cargo graph or dependencies are needed.

Two fresh `rustc --edition=2024 --crate-type=lib --emit=obj -C opt-level=3
-C panic=unwind` builds produce identical complete 191-byte `resting_pair`
functions. **Target 189 bytes versus source 191 bytes: extent mismatch.**
`source.hex`, `source.asm` and compiler relocation records retain the whole
unmodified result. Branch order, direct versus indirect dependency calls,
register choices and the assertion diagnostic differ. No truncation, padding,
normalization or aligned-byte credit is applied. Exact target panic text and
Location are not reproduced by the source assertion.

`driver.rs` builds sequentially at optimization levels 0 and 3. Both match an
independent Python projection of the observed branch/word rules for **6,016
fixtures** (12,032 comparisons). The eight categories include absent user,
empty map, singleton hit/miss, probe hit/miss, null entries and probe bounds.
Fixtures distinguish both sides and all three selected rows; word values
include 0, 2^32−1, 2^53+1, 2^63−1, 2^63 and u64::MAX. Probe indices include
0, count−1, count, count+1 and large values. Bounds before null-pointer fallback
is checked. The test catches the candidate's panic; it does not execute the
target's panic handler or claim malformed real maps are valid inputs.

Eleven in-memory instruction/data/relocation corruptions bypass the outer
artifact digest and are rejected. Two independently built wrong-source
variants (wrong second word, always row zero) also disagree with the fixtures.
The input/output digests, category counts and controls are in observations.
These comparisons validate the reconstructed contract against static evidence,
not execution equivalence or closure of the three dependency implementations.

## Replay and verification

From repository root, no arguments and no tracked-file writes:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-i3908-assets-ownership-resting-pair/replay.py
```

Requires the pinned rustc 1.95, Python, capstone and pyelftools. Builds use one
job at a time, temporary files under ignored `work/`, and no network. Optional
`--record` regenerates this packet's observations explicitly. `verification.log`
records `make doctor verify`, `make reproduce`, the ordinary replay and versions;
verbose make output remains under `work/worker25-round7/`. Full suite/catalogue
remain coordinator work. Pre-existing staged changes outside this packet were
left untouched and are excluded from this commit.

Remaining: helper code/data identity; full bodies and ownership of user lookup,
asset hashing and probing; source type/business names; callers' construction
invariants and side-domain proof; complete adapter identity and panic/unwind
closure. Next resolve `0x3ed2d10` and its returned index contract against the
72-byte entry layout. No full-scope completion is claimed.
