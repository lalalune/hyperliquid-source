# RE-009 #3923 · Typed root rows with inline child loops

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original typed comparison at reference checkout
`7f21f18d2f99514a8d8d5c84635931ecb883bada`, with the
[shared Visit interface](../RE-009-node115-abci-locus-enum-map/root.rs).
All addresses are ELF virtual addresses with exclusive ends. Static only.

## Findings

Six Rust coercions from independently typed rows to `&dyn Visit` reproduce
six 40-byte descriptors. All 240 unrelocated bytes agree. The ELF has
17 R_X86_64_RELATIVE records in these ranges. The 104 bytes outside those
words include six sizes, six alignments and UserState's null drop slot.

| Rust receiver | Table | Size | Slots | Drop | Visit | Constructor |
|---|---|---:|---:|---|---|---|
| TokenInfo | 0x647a628 | 344 | 13 | 0x3d8e1f0 | 0x3d1d470 | 0x3d1d3e0 |
| UserState | 0x6493458 | 64 | 10 | absent | 0x4307310 | 0x4307290 |
| Action75 | 0x6469d00 | 184 | 11 | 0x36e0a20 | 0x4426b20 | 0x4426aa0 |
| Vault | 0x6477c00 | 184 | 13 | 0x3d09140 | 0x44e6290 | 0x44e6200 |
| BookOrder | 0x6484920 | 272 | 10 | 0x4234100 | 0x44eb3e0 | 0x44eb360 |
| Clearinghouse | 0x647a010 | 1296 | 19 | 0x3d93110 | 0x4504270 | 0x43d1030 |

“Slots” counts the child destinations allocated by the constructor. Every
table has alignment 8. The [previous comparisons](../RE-001-node115-bound-fields/)
establish field order and visitor coverage with opaque fields in physical
order. Here [rows.rs](rows.rs) declares real Rust containers, options,
enums and records in projection order. The compiler chooses physical
offsets. The six parents have no explicit layout, filler or size parameter.
The existing [Visit descriptor shard](../../data-windows/fp-abci-visit-descriptors.json)
already registers all six ranges. This packet contributes independent
type and method evidence, with zero new code windows, data windows or
coverage bytes.

## Cross-check of registered layouts

The reference for the [layout packet](../RE-009-node115-abci-visit-descriptors/)
is `6ee2faf6a2b574824d7c5a9752e6321c7ac8287b`. The checker pins its shard,
`candidates.json`, `model.json`, `model.bin` and `crate/src/lib.rs` by SHA-256
in [replay.py](replay.py). It also checks the live registry's target,
single shard reference and two evidence hashes. The indices below are
zero-based. The typed offsets refer to [tables.bin](tables.bin). Model
offsets refer to the registered packet's layout stand-ins.

| Receiver | Window | Candidate | Layout | Model offset | Typed offset | RELATIVE words |
|---|---:|---:|---|---:|---:|---:|
| TokenInfo | 828 | 853 | d_344_8 | 1160 | 0 | 3 |
| UserState | 1146 | 1251 | n_64_8 | 3440 | 40 | 2 |
| Action75 | 324 | 338 | d_184_8 | 480 | 80 | 3 |
| Vault | 622 | 645 | d_184_8 | 480 | 120 | 3 |
| BookOrder | 873 | 907 | d_272_8 | 840 | 160 | 3 |
| Clearinghouse | 789 | 814 | d_1296_8 | 160 | 200 | 3 |

Each typed range intersects exactly one window in that shard. The checker
follows its evidence pointer, validates the retained candidate and
compares the code reference with the observed RIP-relative consumer.
It requires the model slice, typed compiler section and ELF bytes to agree
exactly. Both object descriptions carry R_X86_64_64 with addend zero at
the same offsets. Both descriptions of the executable RELAs must agree
with every actual R_X86_64_RELATIVE entry at that address, including
width, offset and destination.

Action75 and Vault share the same 40 bytes of the layout model. Their
drop targets, visitor targets, constructors and consumer sites differ.
Exchanging the two pointers fails, even when both registered sources
and their digests still agree. The retained typed methods constrain these
identities independently. One further alias is visible in the retained
[model metadata](../RE-009-node115-abci-visit-descriptors/model.json).
Both method symbols of the no-drop `n_64_8` layout contain `Td_64_8`.
The model has no relocation at offset zero for that layout. The checker
uses the full relocation set to establish drop presence. The stand-in
symbol names alone cannot establish the original receiver's type.

## Independent constraints

[Replay](replay.py) verifies a consumer of each descriptor, its RIP-relative
address and the instructions below against the indexed FDE. Names and Rust
types are inferences constrained by these observations and the linked
decoders. [types.rs](types.rs) and [tests.rs](tests.rs) check 17 nested
record layouts and all 76 field projections.

* [TokenInfo](../RE-004-node115-token-info-rmp-decoders/) has an optional
  annotation and two address sets, the second optional. The [JSON reader](../RE-004-i3908-assets-json-struct-readers-wave2c/src/w2c.rs)
  uses a vector of machine words. At 0x3d6990f and 0x3d8e220 the spot vector
  visitor and destructor independently scale by eight. The parent multiplies
  and steps by 0x158 at 0x3d6b61b and 0x3d6b656.
* The [ust decoder](../RE-001-node115-l1-ust-row/) distinguishes signed
  words, counts, the clock, five-way abstraction, bool and optional bool.
  At 0x46a49f3 the parent advances to the key at +72 and at 0x46a4a10
  addresses its value 64 bytes earlier. The entry stride is 96.
* The [delayed action reader](../RE-009-node115-delayed-inline-lists/)
  identifies five buffers. The action switch at 0x79c1bc uses a normalized
  index. Cell 75 points at 0x3715108, which advances past the tag before
  storing 75 twice. Four Vec or String owners and the vendored Bytes type
  reproduce all four sdallocx calls and the indirect tail of 0x36e0a20.
  The exact string interpretation of the second buffer remains open.
* The [vault reader](../RE-009-i11359-compact-locus-vlt/) and
  [drop comparison](../RE-001-i3925-vaults-vault-drop-glue/) identify two
  strings, a follower map and a relationship enum with a child address set.
  The deque path steps by 0xd0 at 0x3c64789 and passes +0x18 to the value
  visitor at 0x3c64795. The table raw bytes also fit Action75. Substituting
  its visit slot fails the dynamic relocation check.
* [BookOrder](../RE-008-fam-a-order-decoders/state/l/src/book.rs) is the
  occupied branch of the [0x110-stride vector](../RE-009-node115-root-110-element-variant/).
  The parent tests the first dword against 2 at 0x4305e87. The other path
  retains the base as the receiver. The [compact order reader](../RE-009-i11359-compact-spot-books-orders/)
  also distinguishes the two optional keys and inline OrderCore.
* [Clearinghouse](../RE-009-node115-clearinghouse-root-layout/) uses a 0x510
  stride at 0x3d676eb and 0x3d67726. The [named fields](../RE-008-clearinghouse-fields-115/)
  and [compact readers](../RE-009-i11359-compact-locus-cls-full/) constrain
  metadata, user positions, oracle records and the main or HIP-3 enum.
  A clock uses three dwords with the zero-date niche for optional clocks.
  The real vendored IndexMap and typed ring/tree enum account for the
  otherwise opaque collection sizes.

## Comparison

[Group](group.rs) uses the [nested slot traversal](../RE-009-node115-abci-field-loops/group.rs)
with inline permission. Each constructor allocates exactly one empty option
per field. Each visit checks the child count and walks destinations in
order, creating missing children, reusing present ones and stopping on the
first error. The transparent field wrapper distinguishes descriptor
identities. The child operations themselves terminate at external `apply`
and `init` calls. Tests supply a recorder. Both object methods of every
child must select the expected ID. All 60 child RIP-relative loads resolve
to 56 distinct tables whose sizes, alignments, drop presence and native
method targets are checked. Confusing the same-size gas amount and token
despite identical descriptor headers fails this ID check.

| Compilation | Methods | Bytes | Raw equal | Fixed equal | Four-byte fields |
|---|---:|---:|---:|---:|---:|
| Visitors and erasures | 16 | 7,639 | 7,212 | 7,207 / 7,207 | 108 |
| Clearinghouse ownership only | 1 | 982 | 869 | 862 / 862 | 30 |

The primary build includes all six visitors, six constructors and four
of the five destructors. Rust aliases the equal-sized ten-child constructors
and the thirteen-child constructors. The checker requires symbol identity
or the same object range. In the primary build the Clearinghouse destructor
is 679 bytes and calls a separate metadata destructor. The companion
`--cfg owned` build takes the drop address of the same typed row without
exposing child trait objects. It inlines metadata destruction as seen at
0x3d93110 and matches all 982 bytes after placement. Exports of the
annotation and collection iterator drop functions keep shared operations
out of line. These are probe settings. A single build reproducing all
17 bodies remains open.

[bodies.bin](bodies.bin) stores the complete unplaced STT_FUNCs. Only
four-byte compiler PC32, PLT32 and GOTPCREL fields with addend −4 are
excluded from the fixed comparison. [records.json](records.json) gives the
field inventory, native operands, GOT resolutions, per-body hashes, raw
comparisons, FDEs, CFI and LSDA. Placement using #115 addresses and S+A−P
recovers all 8,621 bytes. This uses the known link addresses. Effective
CFI and LSDA agree. Rust exception personalities remain symbolic against
0x5cad7b0. The extra models section retains the shorter primary destructor
and 16 local helper bodies. Of the 16 helpers, six pass the fixed
comparison and ten differ in length. Including the primary destructor,
11 of 17 extra models have different lengths. The deeper helper calls,
payload semantics beyond the row boundary, exact original type paths and source build graph remain open.

[tables.bin](tables.bin) contains only the six Rust object sections.
Each erasure function has one relocation to its section. Each object
method uses R_X86_64_64 with zero addend. The corresponding executable
slot must have the method's VA as the RELATIVE addend. The checker
compares the complete slot set and rejects a redirected descriptor.
It also flips a byte inside every code operand, which survives masking
but fails target resolution, and changes an opcode and an unwind extent.

## Reproduce

From the repository root after `make index`, with the #115 artifact,
Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and rustc
1.95.0 installed locally, run

```sh
(cd research/work-items/RE-009-node115-abci-inlined-root-rows && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-node115-abci-inlined-root-rows/replay.py
python3 -B -m unittest discover -s tests -p test_abci_inlined_root_rows_115.py -v
```

Replay invokes rustc directly, with vendored bytes 1.11.1, equivalent
1.0.3, hashbrown 0.17.2 and indexmap 2.15.0. The writer and Visit rlibs
come from this checkout. No Cargo resolution occurs. Flags are recorded
in [offline.log](offline.log) and the script. Two fresh builds must agree.
When replaying from a different directory, Rust symbol hashes may change.
Only such suffixes and compiler-local anonymous IDs are normalized while
preserving their equality classes. All binary files compare exactly.

Only independent Rust tests run, at optimization levels 0 and 3. They
cover wrong node kind, one too few and one too many slots, initialization,
reuse, partial writes and early exit. No captured code is executed.
The Python tests replay retained method and table placements and corrupt
operands, slots, opcodes, candidate pointers, stand-in bytes and source
digests. They also reject duplicate windows and the superseded shard.
The default replay is read-only outside a temporary build directory.
`--write` regenerates only the local `records.json`, `bodies.bin` and
`tables.bin` after the cross-check. The recorded Linux run used one
CPU at nice level 19, a private checkout based on
`3ec973d625a1aced38545d4d46000651ed099323`, and the reference registry
and five pinned layout inputs above. The original typed source, compiler
bodies, tables and records were retained byte for byte.

No milestone or full component claim is requested. Can the same Rust build
preserve the child type identities while inlining the metadata destructor
in the parent and retaining its separate child table?
