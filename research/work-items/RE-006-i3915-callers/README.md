# RE-006, issue #3915. Orderbook callers on node #115

This packet addresses two perpetual book sweeps, their inlined counterpart and three spot submission
adapters under component `orderbook`. The release is Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source base is `7f21f18d2f99514a8d8d5c84635931ecb883bada`. All addresses
are link-time VAs and all ends are exclusive. The analysis uses static ELF
reads and independently compiled MIT Rust. Only synthetic host tests run.

The two entries in [replacements.json](replacements.json) keep the IDs and
complete FDEs of the 1,203-byte probes in `fp-orderbook-p03.json` at
`6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0`. Their
[previous rows](previous.json), original compiler bodies and mismatch
reports remain available. These 1,311-byte builds supersede both extent
mismatches. Each FDE counts once.

## Perpetual order selection and cancellation

Each of the following previously unregistered functions has a complete, matching Rust
section after resolving 13 signed instruction displacements. Each target FDE
decodes through its full 1,311 bytes and contains 289 instructions. The DEX
owner calls the function at the indicated site, then calls the associated apply
function 0x36 bytes later. The book-level snapshot and cancellation loop between
those edges is the allocation to Orderbook here. Neither caller is claimed.

| DEX owner | Call | Book FDE | Removal | Apply |
|---|---|---|---|---|
| 0x54dca80 | 0x54dcc1b | 0x591a800–0x591ad1f | 0x58e36c0 | 0x593b2f0 |
| 0x54dcd30 | 0x54dcecb | 0x591ad20–0x591b23f | 0x58e2a80 | 0x593a7a0 |

* RDI, RSI and RDX carry book, context and event vector. The first walk
  reads book+0xe8 as a ring or tree of 0x70-byte (user, state) rows. The
  20-byte key starts at 0, state at 0x18 and the next map at state+0x20.
  At +0x2c2 the call to 0x5b6d440 selects 0xe0-byte (id, value) rows.
  The dword selector is value+0x48 or value+0x50 for tag 2. The row is
  retained when it equals 10. See `RE-006-node115-user-status-rows`.
* The second walk uses the slab pointer and length at book+0x88/+0x90.
  It skips tag 2 in each 0x110-byte slot and tests dword +0x68 for 10.
  The index increment has a checked overflow path. The Rust source Location
  at 0x64bc368 resolves to `core/src/iter/adapters/enumerate.rs`, line 82,
  column 9. The appended pair takes its id at +0xf0 and user at +0xf8.
* Only after both walks does the loop at +0x42f call removal once per
  32-byte snapshot row, with the id in RSI, user pointer in RDX and reason
  byte 2 in R9D. Duplicates survive. Both removals reach their respective
  counters 0x5913680 and 0x59138d0 at +0x5b9 and +0x9fa.
  Each sweep finally pushes a 696-byte event whose first two words are 3
  and 0x8000000000000002, including on an empty snapshot.
* In each removal the call at +0x76e enters 0x58eb9d0. Instructions at
  0x58eba12, 0x58eba16 and 0x58ebc76 carry the slot word at +0x68 via
  stack +0x28 into RSI. At 0x58ebc80 the GOT slot 0x64e5a58 resolves to
  0x4497070. Entry 10 in the relative jump table at 0x7cf5b0 selects
  0x449722b, which builds the 20 bytes `Trailing Stop Market` from
  0x7d28d6 and an immediate. This supports the kind inference for the
  selection. See `RE-006-node115-order-kind-name` and
  `RE-006-i3915-remove-counters`. Reason 2, the journal variant name,
  the scheduling policy and the nominal Rust types remain open.

## Reconstruction and validation

`sweep.rs` implements collection, checked enumeration, cancellation calls and
the append. Names are descriptive. The context and unread ranges are opaque.
`userrows.rs` adapts the existing MIT ring/tree projection, and `jem.rs`
uses the prefixed allocator projection from `RE-006-i3915-book-user-sweep`.
The build authenticates `RE-006-i3915-book-event-release/record.rs` with
SHA-256 `9b4cc80b98d760be87f0255c7a8ac2e85c5fc0a7e86ca162906d2787872d469b`
and removes its allocator crate import in a temporary copy. The independent
removal ABI remains unresolved at link time. A test-only callback records
arguments and invalidates the two input collections on each call.

`compare.py` authenticates the target, reads actual .eh_frame FDE bounds,
checks internal branches and all calls, and compares the entire unplaced
STT_FUNC section twice from fresh builds. The unplaced section SHA-256 is
`53258af815692acf9562b9b18dfb29782d849e0c6abbd34f13cea0c42660138c`.
Each comparison retains 1,270/1,311 raw equal bytes and 1,259/1,259 equal
bytes outside the 13 compiler RELAs. No other masks are used. For PC32,
PLT32 and GOTPCREL the four zero bytes at each verified operand are replaced
in memory by destination − field VA − 4. Both complete linked comparisons
then have 1,311/1,311 equal bytes. The replacement rows reference the unplaced bytes
in `bodies.bin`. `records.json` retains raw differences, ordered symbol and
destination lists, dynamic pointers, Location, call evidence, helper results
and unwind material. The CIE, FDE and LSDA comparisons resolve personality,
PC and LSDA references, recompute the CIE distance and accept only zero final
FDE alignment padding at the linker boundary.

The independently emitted selector, row reserve and journal growth sections
match all 437, 142 and 100 bytes respectively after checking their own
relocations. Shared destinations include 0x5963650 and 0x513dd30. These
comparisons receive no additional windows. The tree delegate is 5 bytes,
its underlying iterator 508 versus 540 bytes, the record destructor 1,483
versus 1,091 bytes, and the cancellation call boundary 6 versus 3,136
bytes. No transitive helper closure or final allocator link is claimed.

Seven host tests include layouts, wrapped rings, multi-node trees, 456-row
growth, both selectors, adjacent kinds, duplicate ids, removed slots, mutation
during callbacks, pre-existing journal and empty cases, plus three tests
from the record projection. Each sweep has 1,382 negative checks covering
all byte flips, malformed and missing relocations, swapped destinations,
truncation, shifted base and damaged CIE, FDE and LSDA.

## Inlined DEX sweep. Negative comparison

The third DEX registry driver 0x2bf9660 calls 0x23fd480 at 0x2bf97fb
and apply 0x2419810 at 0x2bf9831. Its book FDE ends at 0x23fdb51.
The selector, reserve and cancellation calls are at 0x23fd8b0, 0x23fd99b
and 0x23fda3f. The selector at 0x233c470 and reserve at 0x231e050 match
the independent Rust helpers after placing their own fields. Cancellation
at 0x23ce3e0 remains an 8,730-byte open boundary. The journal growth
helper is shared. The journal stride and marker are also present here.

`inline.py` enables `--cfg inline_tree` on the same Rust implementation.
The only source choice is inlining the outer B-tree step. The complete
compiler section and target both have 1,745 bytes. They decode to 397 and
398 instructions, respectively. The target places one of its branch paths
at 0x23fd8e2. The Rust build keeps it inside the tree traversal. The first
call relocation is at compiler offset 0x441 and target offset 0x431.
The script checks all 16 destinations independently in each body, including
the two additional `navigate.rs` Locations and the overflow Location. It
retains 771 raw and 712 post-placement byte differences without alignment
shifts or masks. The unwind comparison also fails. `inline.json` holds both
difference lists, unplaced independently generated bytes, metadata, edges
and helper details. All 32 operand corruptions are rejected. No window is
requested for this root.

## Spot submissions. Negative comparisons

The daily fee sweep and order maintenance share a book submission adapter.
The association with fee processing follows the direct edges from the
drivers in `RE-004-node115-daily-fee-sweep-twins` and a third driver with
the same fee address pattern. Order maintenance has callers that reference
the 28 bytes `hyperliquidity_ensure_orders` at 0x91f289 or 0x616aa1.
`spot.py` verifies the RIP-relative references, both call chains, timing
wrappers and the return consumers. Caller and engine labels describe
observations and inferred roles. This does not assign those owners new
coverage.

| Fee driver → fee wrapper | Named caller → maintenance | Adapter FDE | Engine |
|---|---|---|---|
| 0x54c6a10 → 0x58dd1e0 | 0x5185480 → 0x5185700 | 0x5187640–0x5187ab8 | 0x590da50 |
| 0x54c6c90 → 0x58ddbc0 | 0x5185200 → 0x51866a0 | 0x5187ac0–0x5187f38 | 0x5905cf0 |
| 0x2becfd0 → 0x2d21c80 | 0x2d1d600 → 0x2d1d880 | 0x2d1ea60–0x2d1ee55 | 0x23f0a80 |

* The adapter consumes a 224-byte order via RSI. RDI carries result storage,
  RDX the book, RCX the context and R8 an event vector. The two copied
  vectors have 8-byte and 32-byte elements at order+0x30 and order+0x58.
  Each is represented by capacity, pointer, length. The second permits the
  absent capacity 0x8000000000000000. The first two roots check high length
  bits by shifts of 61 and 59 before allocation. The shorter root takes a
  separate zero-length path. No claim is made about invoking Rust with
  invalid vector invariants.
* The adapter supplies the clone to the engine, with ECX zero at the call.
  `None` is the hypothesized optional argument. On a leading word equal to
  0x8000000000000000, it stores that sentinel and releases positive signed
  capacity at +8 using the pointer at +16. Otherwise six load/store pairs
  move all 88 bytes. `spot.py` checks the instruction operands, producer
  registers and exact coverage of this success interval. Fee wrappers drop
  a successful result. Maintenance reads its +0x38 word and writes it to
  the selected 24-byte row before dropping the result. The specific order
  identifier type and error variant names remain inferred.
* `spot.rs` uses the MIT order layout in
  `RE-006-i3915-orderbook-core-drops-and-lookup/jem_drops/src/bin_a.rs`
  and the ABI projections in
  `RE-006-node115-orderbook-spot-system-order-match/lib_jem.rs`. The error
  variant indices only supply a candidate niche layout. No matching
  logic is supplied at the external engine boundary. The test-only observer
  checks distinct allocations, exactly one callback, preserved fields and
  event forwarding. Four tests exercise the layout, absent/empty/nonempty
  vector combinations, successful transfer, owned and unowned errors and
  unwinding.
* The 32-codegen-unit ThinLTO build produces 1,147 bytes and 240
  instructions versus 1,144 and 240 for each of the first two roots.
  The one-unit build produces 1,027 bytes and 210 instructions versus
  1,013 and 208 for the last root. The stack reservation is 0x208 versus
  0x1f8 and the success moves differ. The 15 calls per root agree in order,
  symbol role and form, with dynamic slots and direct target addresses
  checked. The 32-unit order destructor places exactly at both 0x51c7af0
  and 0x2e02220, including the final indirect jump to deallocation. The
  one-unit order destructor is only 57 of 62 bytes by extent. This separate
  helper result is already covered elsewhere.
* `spot.json` contains the full unplaced compiler bytes and unwind data
  from two clean builds per configuration, actual RELAs, complete target
  FDE identities, call records and successful payload transfers. All 38
  controls per root reject changed target operands, malformed source RELAs,
  missing records, a shifted VA and damaged stores. There is no aligned
  comparison, mask or registration for any of these three unequal extents.

## Reproduce from the repository root

Use Linux x86-64, Python 3 with Capstone and pyelftools, the authenticated
artifact, and rustc 1.95.0 with rust-src. The offline log records versions.
No Cargo resolution, target execution or network access is needed. Rust
compilation uses edition 2021, opt-level 3, overflow checks, PIC, 256 codegen
units, lib object emission and compiler-source prefix remapping. The script
specifies the complete rustc commands. The spot comparison uses staticlib,
ThinLTO and saved objects with 32 and 1 codegen units. Use `--write` only to regenerate this
packet's comparison outputs and `replacements.json`.

```sh
P=research/work-items/RE-006-i3915-callers
rustfmt +1.95.0 --edition 2021 --config skip_children=true --check "$P"/{sweep,userrows,jem,spot}.rs
python3 -B "$P"/compare.py
python3 -B "$P"/inline.py
python3 -B "$P"/spot.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

These are bounded comparisons. No whole-module, whole-node, runtime or
progress gate claim follows. The next question is whether the underlying
cancellation helpers can be independently recovered through the book update
and event append paths with their actual context.
