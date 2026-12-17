# RE-010 #3925: vault staging-ring growth and insertion composition

Component: vaults. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `91b698b8651627259f4e86e3c35bd0f8d515e917`.
Authored Rust, tests and interpretation: MIT. Static-only, offline target
inspection; only independently authored Rust tests execute.

## Bounded question and overlap

The preceding ring-insert packet stopped at full capacity. This increment
recovers the **successful allocation request and physical row relocation**
behind that stop, then tests composition with the existing insertion recovery.
The allocator itself, native error reporting and tree promotion remain outside
this increment. No gate or new byte-identity credit is requested.

The latest-main inspection found that the foundation-map-helpers packet already
compares 140 non-relocation bytes of this 152-byte growth body, and the
vecdeque-growth-link packet already covers compiler/link candidates. Those
results are not new here. Vault packed-writeback's replay names the same helper
but substitutes a grow callback for its allocation step. The distinct missing
work here is an independently authored, statically grounded successful-growth
API and exhaustive small-layout composition with the previously recovered
vault insertion. Main's owned crate did not contain this recovery when checked;
`validation.json` records the fetched revision and source hashes. The catalogue
lists this crate under vaults; the seed candidates remain empty. No shared
registries, prior evidence or existing source files were changed.

## Observations

All addresses below are ELF virtual addresses. Replay authenticates the whole
input and decodes actual `.eh_frame` FDEs, not next-start approximations:

| Body | FDE, exclusive end | Bytes |
| --- | --- | ---: |
| Ring growth | 0x455e070..0x455e108 | 152 |
| Capacity/allocation request | 0x43bbe20..0x43bbe84 | 100 |
| Allocation-layout and result helper | 0x43bd550..0x43bd639 | 233 |

`observations.json` preserves the complete compact instruction rows for these
three bodies, hashes, internal CFG edges, external calls/tail calls, original
relocation records and compiler relocation sites. The insertion call at
`0x4546ca9` is separately checked inside FDE `0x4546c80..0x4546d7e`.
Its RELATIVE slot `0x64eabf8` resolves to `0x455e070`; that helper calls
`0x43bbe20` through RELATIVE slot `0x64e67d0`.

The descriptor remains capacity/+0, allocation pointer/+8, head/+16 and
length/+24. Growth saves the old capacity before allocation. Its capacity
helper requests `max(4, 2 * old_capacity)`, passes alignment 8 and row size 32
to `0x43bd550`, and installs the returned pointer and requested capacity only
on the non-error result. The layout helper rejects multiplication overflow or
byte size greater than `2^63 - alignment`. Consequently the valid 32-byte-row
capacity ceiling is `(2^63 - 8) / 32 = 2^58 - 1`. The new Rust API rejects
invalid old allocations before arithmetic; on valid allocations native doubling
cannot overflow u64. Native failure reporting remains unresolved.

After a normal successful allocation, head and length remain unchanged until
relocation. Let `C` be old capacity, `N` new capacity, `H` old head, `L` length.
If `H <= C-L`, the live rows are contiguous and no copy occurs. Otherwise the
high-address part has `A=C-H` rows and the low-address part has `B=L-A` rows.
If `A <= B` **or** `N-C < B`, the high part moves to `[N-A,N)` with memmove and
head becomes `N-A`. Otherwise the low part moves to `[C,C+B)` with memcpy,
and head stays unchanged. For the validated doubling policy `N-C >= C >= B`;
the insufficient-slack alternative is unreachable, but is retained in the
Rust plan. Ties therefore move the high part. Length is never changed here.
The high move can overlap; the low source/destination do not overlap.

Static symbol/relocation resolution identifies `memmove` at GLOB_DAT slot
`0x64df568` and `memcpy` at `0x64df508`. Normal alignment-eight allocation
uses RELATIVE targets `0x6355830` (new allocation) and `0x635a7a0` (resize).
The other allocator slots and error reporter are retained as resolved addresses,
not claims about recovered implementations. Preserving the old allocation's
bytes on normal successful resize is an explicit external contract.

## Independent Rust and controls

`src/node115-vault-redistribution/ring_growth.rs` supplies `growth_plan` and
`relocate_after_growth`. The caller supplies a new slice of exactly the planned
length, preserving the entire old physical prefix. This makes allocation a
visible boundary. No native allocator is substituted or executed. The module
preserves all 32 row bytes, moves only the selected segment and updates head.
Invalid layouts, overflow and wrong supplied lengths return errors without
mutation; these safe-API errors differ from the native reporting ABI.

The existing scalar library remains byte-for-byte unchanged because prior
packets pin it. As with ring.rs, the integration test includes this module
directly. Public export and native caller integration remain future work.

The deterministic test fixture fills byte `j` of row `i` with
`(37*i + 11*j) mod 251`; inserted rows contain 255 in all 32 bytes. The oracle
constructs expected destinations from a snapshot and logical row order,
independently of the implementation's copy primitive. It checks every physical
slot, including unused slots and row padding, for **11,969** layouts: capacities
0..32, every valid head and every length 0..capacity. A further **11,969**
full-ring/index combinations grow first and then use the previous `insert_spare`
implementation, checking every live output row, resulting length and insertion
slot. Empty, contiguous-end equality, both wrapped sides, ties, capacity minima,
maximum permitted growth, first rejected growth and atomic-error cases occur.
These finite checks are not a proof for every usize value or captured execution.

Replay checks 45 semantic instruction facts, the insertion xref and four
specific call bindings. All **49** instruction/binding corruption controls
bypass the whole-body hash and fail their relevant checks. Four compiled source
mutants also fail: moving low on ties, minimum capacity two, dropping byte 31,
and accepting the first capacity past the layout limit.

Two Rust 1.95.0 / LLVM 22.1.2 optimized object builds are byte-identical. The
unmodified compiler object is retained. The planner is 206 bytes with no
relocations. The relocation API is 396 bytes, with one memmove call, three
panic calls and four data relocations. All eight relocation fields are checked
against their actual RIP-relative instruction, type and addend -4; referenced
local sections are hashed. The compiler uses memmove for both copy cases,
unlike the target's separate memcpy path. These are ABI-different projections
of the 152/100/233-byte native bodies: no concatenated windows, normalization,
truncation or aligned byte-percentage claim. Native allocator/error bodies,
compiler panic/data closure, ABI and whole-node identity remain open.

## Replay and verification

From repository root, with installed rustc/cargo 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33:

```sh
p=research/work-items/RE-010-i3925-vaults-rebuild-ring-growth
python3 "$p/replay.py"
CARGO_BUILD_JOBS=2 cargo fmt --manifest-path src/node115-vault-redistribution/Cargo.toml -- --check
make doctor verify
make reproduce
sha256sum -c "$p/MANIFEST.sha256"
```

Replay authenticates and compares retained evidence, performs two object
builds, runs the whole owned crate's debug/release tests offline and runs all
four Rust mutants. No-argument replay changes only ignored work/ and build
outputs, never tracked files. `--write` is the explicit evidence-generation
mode. Exact compiler flags are retained in observations.json; builds use at
most two jobs. `validation.json` records actual command results and log hashes.
The full repository suite/catalogue is assigned to the coordinator.

Remaining gaps: allocation implementation and error/unwind semantics, native
ABI integration, tree-entry promotion/search, dynamic copy-library identity,
whole-function and whole-node equivalence. Next bounded question: recover the
flat-to-tree staging-map transition before composing growth into the enclosing
selected-entry accessor. No milestone changes.
