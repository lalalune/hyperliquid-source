# RE-010 #3920: source-built DEX name error data closure

Component: dex-registry. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d` on
`codex/verified-round5-37`, created from fetched main with a clean checkout.
Static target analysis only. Independently authored MIT Rust fixtures execute.

## New proof and overlap

The clearinghouses-identity packet matches the 114-byte owned-message helper
`0x446a860..0x446a8d2` but explicitly excludes its pointed-to data. The
creation-names packet proves the validator and caller routing, and decodes
these strings, without comparing compiler-generated message tables. The
existing table-data-identity packet compares MAX_PERPS, DEFAULT_TIME, serde
field tables and panic Locations, not this data object.

This packet closes the complete three-entry error-message data object against
two fresh Rust builds: **24 length bytes, 12 relative-offset bytes, and 126
string bytes**. No new credit is claimed for the already matched helper,
validator, or caller path. Earlier worker packets cover result ownership,
annotation projections and commit unwind; none is repeated here. The latest
catalogue lists metadata/clearinghouse scope and risk/assets dependencies;
seed-candidates has no inferred address seeds. All authored files stay here.

## Observations and comparison

Addresses are original ELF virtual addresses. `observations.json` records file
offsets, full FDE hashes, FDE/CIE addresses, source hash, compiler identity,
original data bytes and source relocation records. `contracts.tsv` preserves
all 114 helper bytes as decoded instructions plus selected caller instructions.
The caller and validator are fully decoded to authenticate boundaries, but only
the selected caller edge is tested here; their semantics remain prior evidence.

| Selector | String address | Length | Message |
| --- | --- | ---: | --- |
| 0 | 0x7d230a | 53 | Perp DEX name must be between 2 and 4 characters long |
| 1 | 0x7d233f | 25 | cannot use canonical name |
| 2 | 0x7d2358 | 48 | Perp DEX name only accepts lower case characters |

`name.rs` implements an enum-to-borrowed-string helper. The compiler emits
three u64 lengths and three signed i32 offsets. The replay locates both source
tables through the helper's actual ELF relocations, and obtains the strings
through the offset table's relocations. It never uses target bytes as Rust
initializers or patches compiler code.

The target length table is `0x7d35d0..0x7d35e8`; the relative table is
`0x7d35e8..0x7d35f4`. These are complete logical three-entry extents, established
by the selector domain and compiler table sizes, not inferred target symbols.
The target loads lengths with stride 8, sign-extends offsets with stride 4,
and adds the **table base**, not the address of each entry. Each compiler
R_X86_64_PC32 relocation has addend equal to its entry offset (0, 4, 8), so
S+A-P cancels that offset. Omitting this distinction misplaces entries 1 and 2.

Placement anchors use the unique concatenated 126-byte ordered source-string
block in target `.rodata`, independently of target table contents. The middle
string alone has six occurrences; the complete ordered block has one. This
observed adjacency is a placement assumption verified for this target, not a
promise about other builds. All 150 nonrelocated bytes match raw. All 12
relative bytes match after applying the three compiler relocations. No masks.
Link-layout discovery outside this object remains open.

The caller's actual FDE is `0x4469de0..0x446a859`. At `0x446a224`, slot
`0x64e5fe8` resolves to validator `0x446ab10..0x446ad57`. The caller compares
AL with 3, branches to `0x446a30b` for errors, zero-extends AL into ESI, and
calls the message helper at `0x446a316`. The helper allocates the selected
length, copies exactly that many bytes from static storage, and writes owned
error tag 0xf0 with capacity/length equal to the selected length. Its linked
allocator and allocation-error edges and dynamic memcpy symbol are verified.
Their bodies, allocation failure and cleanup behavior are not reconstructed.
This adds data identity to existing ownership evidence; it does not turn the
borrowed Rust fixture into an ABI match for the owned target error carrier.

## Reproduce and controls

From repository root, no arguments and no tracked-file writes:

```sh
python3 -B research/work-items/RE-010-i3920-dex-registry-ownership-name-error-data/replay.py
```

Python 3.12.3, Capstone 5.0.7 (x86-64 Intel), pyelftools 0.33, repository FDE
reader, rustc 1.95.0 (59807616e 2026-04-14). Object builds use edition 2021,
`--crate-type lib --emit=obj -C opt-level=3 -C relocation-model=pic`;
fixtures use `--test`. No Cargo graph or external Rust dependencies. Two fresh
objects are byte-identical. Work products use a temporary directory under
ignored `work/` and are removed on exit. `--write` is an explicit maintainer
option to regenerate observations; ordinary replay checks exact equality.

Two Rust tests cover all 256 selector bytes through a safe optional adapter,
message lengths/ASCII/non-NUL content, and repeated borrowed pointers. Selectors
3..255 are rejected by that adapter; this does not claim the target enum helper
accepts invalid discriminants. The compiler-table comparison, not these tests
alone, grounds the valid-selector messages in #115.

Eleven controls reject changed length, offset, text, selector guard, signed
load, output tag, table-base placement, swapped source strings, truncated source
table, shortened FDE and whole-file digest. Target instruction/data mutations
run below the digest guard. Default replay checks complete saved observations.

`make doctor verify` and `make -j2 reproduce` passed; summaries and replay output
are in `verification.log`, verbose baseline logs under `work/worker37-round5`.
The standard reproduce target also checks the retained visor inventory; no
visor execution or separate visor research occurred. Full suite/catalogue
remain coordinator-owned. An exploratory `no_mangle` export conflicted with
`forbid(unsafe_code)`; removing that unnecessary attribute fixed the build.
An initial single-string unique-anchor check correctly failed on the repeated
canonical message; the complete ordered block resolves the ambiguity.

## Limits and next question

Observed: bytes, relocations, original addresses, selectors and dependency edges.
Inferred: enum/error role names. New scope: five complete logical data objects,
162 bytes; no new full-function code comparison, whole-ELF identity, or gate
change. The Rust borrowed helper has a different ABI and purpose from target
owned-error construction. Original source spelling, allocator/helper closure,
registration state invariants and broader DEX metadata identity remain open.
Next resolve the lazy deployer-check static's initializer/data ownership, which
is also explicitly excluded by the existing clearinghouses code comparison.

Pre-commit fetch reached `8e5c836fd428db0278924fae5cbf56552a7730f4`.
New DEX limits, vote-event and validator-state changes do not overlap this
object; the three reference packets above are unchanged. No merge or rebase.
