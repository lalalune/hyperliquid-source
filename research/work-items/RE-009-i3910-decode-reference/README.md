# RE-009 #3910 · What changed in the 27 archive reader references?

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All node addresses below are ELF virtual addresses. The window is
`0x1968f20..0x196beff`, 12,255 bytes. Analysis was static.

**One linked Rust build passes 163 of 172 immediate reference checks.**
The [earlier checker](../RE-009-i3910-storage-reference-check/) passed 145.
All 145 retained their classes. Sixteen `other` and two `callees` became
`code`. Nine `other` remain. [comparison.tsv](comparison.tsv) explains
all 27 previously disputed fields, including repeated uses of each symbol.
This packet adds no registration, removes no historical failures and
requests no gate or percentage change.

| #115 destination | Role | Uses | Old / linked / #115 bytes | Linked class | Child checks |
| --- | --- | ---: | --- | --- | ---: |
| `0x17b82e0` | block enum | 2 | 725 / 725 / 725 | code | 13/13 |
| `0x41d5d90` | checked conversion | 2 | 456 / 828 / 828 | code | 8/16 |
| `0x183e710` | binary visitor | 1 | 1,988 / 1,685 / 1,983 | other | — |
| `0x18bdbb0` | convert admission error | 2 | 231 / 218 / 218 | code | 9/11 |
| `0x188f050` | release block body | 6 | 366 / 446 / 446 | code | 11/13 |
| `0x18a49a0` | release archive row | 2 | 623 / 710 / 696 | other | — |
| `0x247ce10` | release tree | 2 | 418 / 96 / 96 | code | 0/1 |
| `0x2327e80` | release system transaction elements | 2 | 119 / 189 / 173 | other | — |
| `0x2327c00` | release receipt elements | 2 | 407 / 114 / 116 | other | — |
| `0x1896930` | release precompile map | 2 | 224 / 297 / 297 | code | 4/8 |
| `0x18a86d0` | release system transaction vector | 2 | 195 / 94 / 94 | code | 3/4 |
| `0x18a4f00` | release receipt vector | 2 | 94 / 190 / 192 | other | — |

## What each comparison establishes

1. The [earlier blinded placement](../RE-009-i3910-archive-decoders/) inferred
   destinations for 61 distinct symbols from disjoint observations. The first-use
   offsets in its compiler object join every prior discrepancy to one binding.
   Its callee address agrees in all 27 cases, including the `0x64e25a8` GOT
   slot for the conversion. That answers where a reference leads. A helper
   at that address can still have different code.
2. [build.sh](build.sh) compiles a separate Rust comparison harness with the
   real archive crate, vendored RMP, Serde, Alloy and jemalloc. The linker
   emits a normal executable and retains relocations. No target operand,
   rendered target byte or address assignment enters the build.
   [object.bin](object.bin) is the unrelocated Rust section and
   [linked.bin](linked.bin) the actual linked reader. [link.json](link.json)
   records the object and ELF digests, linked symbol addresses, addends,
   GOT resolutions and one PLT import. All 172 signed operands replay from
   these records. The 54 PC32, 69 PLT32 and 49 GOTPCREL fields each cover
   four bytes. The other 11,567 bytes agree exactly with #115.
3. [check.py](check.py) reruns the original `refs.windows` on saved post-ThinLTO
   objects. It discards that checker's target-derived `body`. The original
   checker reads #115 operands for destination comparison. Its labels are
   90 code, 29 data, 26 symbol, 13 location, 5 table, 9 other. The
   [records](records.json) also check the seven newly matching helpers
   separately, following the symbol actually named by the caller.
   A `code` result uses the checker's candidate search. [deep.py](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/deep.py)
   accepts a unique template without recursively proving each child.
   For multiple candidates it checks known callees and can keep the original set.
   These are immediate classifications only. For example the 96-byte tree destructor agrees outside
   its relocation but its single child differs. The conversion's assembly,
   header hash, roots and release calls still have differences. The probe's
   tag-357 formatter has 35 bytes versus 14,879 at `0x46ef710`.
4. [alternate.py](alternate.py) moves the same reader and release wrappers
   into the binary crate and uses 16 codegen units. Its two `any_num` calls
   are direct, where the main build uses GOT loads at +0xc7 and +0x7d6.
   This reader is **12,253 bytes and excluded**. Its linked calls do reach
   matching bodies for `0x18a49a0` (24/24), `0x2327e80` (6/7),
   `0x2327c00` (4/4) and `0x18a4f00` (6/6). The system item's transaction
   release reaches a five-byte wrapper instead of the 637-byte `0x23097b0`.
   Its binary visitor measures 1,935 bytes. [alternate.json](alternate.json)
   keeps the control separate. The earlier [archive-bin](../RE-009-i3910-archive-bin/)
   comparison used a different model for the 1,983-byte visitor. None of
   these results closes the nine unresolved references of the primary build.

## Reader correction

The [value site](map.json) initializes the readable byte to zero at
`0x26985fb`, sets depth 32 and calls the archive reader at `0x2698618`.
Both archive arms load `[r14+0x24]` at `0x19698d0` and `0x196a5e8` for
`0x18c9bc0`. The nested map and pair-sequence paths load the same byte at
`0x2799a94` and `0x1950829` for `0x1bca080`. [map_check.py](map_check.py)
checks both dispatch tables for bin8, bin16 and bin32, length loads, the
mode branches, the equal-pointer path to each empty collection and the
shared expectation string at `0x5f7437` via both diagnostic vtables.

The previous [UniqueMap reader](../../../src/node115-db/archive-block/wire.rs)
used `deserialize_map`. In [RMP 1.3.0](../../../src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs)
that forwards to `any_inner(visitor, true)`. Binary mode in the corrected
reader requests `deserialize_seq`, which passes false. For a bin payload
RMP then yields one integer per byte. An empty bin supplies no pairs and
succeeds. The first nonempty byte cannot supply a tuple. Readable mode
continues to request `deserialize_any`. A persisted value with readable
mode enabled was not observed.

[map_binary.rs](../../../src/node115-db/archive-block/tests/map_binary.rs)
covers compact and named rows, both nested collection forms, all three
length markers, all 256 first bytes, truncation, readable mode and scalar
errors. Re-encoding uses the canonical empty pair sequence. On the old
reader two of the three new tests failed. All 35 default archive tests
passed with the correction.

## Source and limits

[probe.rs](probe.rs) derives the reader around the production wire types
and checked block shape. It reuses the retained collection callers from
[row-link](../RE-009-i3910-row-link/) and the transparent item-release
experiment from [archive-bin](../RE-009-i3910-archive-bin/).
[admission.rs](admission.rs) adapts the [checked conversion](../RE-009-i3910-archive-checked/)
to Serde `try_from`, including the cached hash, signed transaction
conversion and actual root calculations. The [error layout](tags.rs)
adapts the [error drop probe](../RE-005-node115-error-drop-glue/candidate/src/tags.rs)
to 112 bytes and alignment 16. Only tag 357 can be produced here.
Formatting other tags returns a formatting error. Other error payloads, the original crate boundaries and the full error
display routine remain outside this reconstruction. The Cargo graph is
the comparison harness's own. No original Cargo graph is inferred.

## Evidence

Change types: non-ui

Test results: The two independent profile checks, six corruption controls,
map-branch replay and archive tests are recorded in [offline.log](offline.log).

Proof of change: The linked reader improves 18 prior fields while retaining
all historical matches. [The old mode](old-reader.bin) used `mov edx, 1` at both map calls.
Changing only `wire.rs` to its earlier version (SHA-256
`014ba468b3f44d362672824a7c4753e0cf75489b2a8755163d78bd105fe33841`)
changed 24 instruction bytes, exactly +0x9b0..+0x9b8 and +0x16c8..+0x16d8.
The relocation offsets and types stayed the same. Remaining helper, unwind,
layout and whole-image comparisons stay open. No new FDE or LSDA equality is claimed here.

Runtime logs: Only independently reconstructed tests ran. The captured
node and the two linked probes were never executed.

Run from repository root with the pinned #115 artifact. Static replay uses
the repository's Python tools and Capstone. Fresh builds also need Linux
x86-64, Rust 1.95.0, pyelftools, the vendored dependencies and two unused
output directories. The second build is a sensitivity control.

```sh
p=research/work-items/RE-009-i3910-decode-reference
python3 -B "$p/check.py"
python3 -B "$p/alternate.py"
python3 -B "$p/map_check.py"
bash "$p/build.sh" work/decoder-primary primary
bash "$p/build.sh" work/decoder-control binary
cargo +1.95.0 test --offline --locked -j1 --manifest-path src/node115-db/archive-block/Cargo.toml
```
