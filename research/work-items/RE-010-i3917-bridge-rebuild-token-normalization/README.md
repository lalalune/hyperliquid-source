# RE-010 #3917: recursive bridge token normalization

Component: bridge. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `2d65fbbc2` (fresh `codex/verified-round7-32` from origin/main).
Pre-commit fetch: `9cfee5563`; no changes to either relevant ABI/word crate
since the base.
Claim: independently authored Rust **shape projection**, supported by complete
static predicates and normalization control flow. No native ABI or code identity
claim, target execution, emulation, hashing, signing, or gate change.

## Distinct missing implementation

The existing `src/bridge/src/request.rs` private encoder has only flat request
tokens. The preserved worker commits `4cb7d906c`, `136841a3c`, and `cee308377`
cover collection, a dynamic byte tail, and head/tail sizing respectively. This
increment implements their upstream recursive **classification/normalization**
step as a new module under the existing registered `node115-bridge-word-flatten`
crate. The existing crate root is pinned by preserved evidence, so the module
is compiled through packet-owned `harness.rs` and is not yet exported by that
crate. This is a tested implementation candidate with integration pending. It does not
change files added by unintegrated prior commits. The seed catalogue contains no
inferred seeds; the older request-token-path packet supplies leads, checked here
against original FDEs, instruction bytes, tables and caller edges.

`TokenShape::is_dynamic` implements all ten valid raw token classes, including
nested fixed arrays and tuples. `TokenShape::normalize` maps those shapes to the
five encoder classes, preserving child order and the native rounding/truncation
order. The new module exposes safe semantic types, not native pointers. Lengths
are descriptors; huge boundary values do not allocate or read those byte counts.
`NormalizeError` represents native arithmetic panic conditions explicitly. This
API difference is intentional and prevents a native error-ABI equivalence claim.

## Original observations

All coordinates below are ELF virtual addresses. These `.text` file offsets
are VA minus `0x1000`. `records.json` pins FDE records and full-body hashes;
`observations.asm` retains instruction bytes for exactly the three full bodies,
without padding or nearest-symbol labels. Capstone decodes every byte.

| FDE | Bytes | Observed role |
| --- | ---: | --- |
| `0x169da90..0x169db2e` | 158 | Recursive dynamic predicate A |
| `0x169db30..0x169dbce` | 158 | Recursive dynamic predicate B |
| `0x169dcc0..0x169de5b` | 411 | Normalization of one token |

The predicate tables at `0x47b6b8` and `0x47b6d8` dispatch raw tags 2..9.
Tags 0,1,3,4,5 are static; 2,6,8 dynamic. Tag 7 scans children through predicate
B; tag 9 through A. Empty scans return false, and any dynamic child returns true.
Both predicates recurse over native 40-byte child slots at pointer +16/count +24.
The distinction between A and B is retained in the oracle's call routing.

The ten-entry table at `0x47b72c` gives normalization dispatch:

| Raw tags | Result |
| --- | --- |
| 0,3,4,5 | class 0, one word |
| 1 | class 0, `u32((length + 31) >> 5)` |
| 2,6 | class 2, the above truncated count plus one |
| 7,9 | normalize all children, then class 3 if any is dynamic, otherwise class 1 |
| 8 | class 4 with normalized children, including empty arrays |

The length-addition comparison rejects lengths above `u64::MAX - 31`.
At `0x169dd78`, the dynamic count check is explicitly **EAX**, after a 64-bit
shift. Therefore `2^32 * 32` yields static count 0 or dynamic count 1; a
rounded low-32-bit count of `0xffffffff` rejects the dynamic increment. This
is recovered arithmetic behavior on synthetic length descriptors, not a claim
that such buffers are feasible or accepted by any request path.

The normalizer calls the vector mapper at `0x169c190` before classifying groups;
its FDE and the mapper's direct call back into `0x169dcc0` are recorded.
Thus child arithmetic failure precedes outer class selection. Panic calls use
slot `0x64df520`; panic Location addresses are `0x6408d88`, `0x6408da0`, and
`0x6408d70`. Their instruction operands are preserved, but panic metadata,
allocator behavior and unwind behavior are outside the semantic API claim.
The established downstream consumers are head/tail sizing at `0x169e650` and
`0x169e6d0`. This change does not wire the semantic enum into a native encoder.

## Implementation and checks

Run from repository root; all output/build writes go under ignored `work/`
except Cargo's ignored crate target directory. No arguments are required.

```sh
python3 research/work-items/RE-010-i3917-bridge-rebuild-token-normalization/replay.py
cargo test --offline --locked -j 2 --manifest-path src/node115-bridge-word-flatten/Cargo.toml
make doctor verify >work/worker32-r7/doctor-verify.log 2>&1
make reproduce >work/worker32-r7/reproduce.log 2>&1
```

The replay uses Python, Capstone 5.0.7, pyelftools 0.33, and rustc 1.95.0
(`59807616e`, LLVM 22.1.2), Linux x86-64. It reuses the repository's static
ELF/FDE reader in `RE-001-node115-registry-row-labels/verify.py`. Rust builds
are sequential, edition 2021, optimization 3, overflow checks enabled; the
fixture executable uses optimization 2. The module has only Rust alloc/core dependencies. The existing crate
regression check uses its unchanged lockfile; the packet harness uses rustc directly. Only newly authored test executables run.

The oracle follows decoded original jump destinations and observed branches;
it is not a target-instruction interpreter. 1,891 cases cover all tags, empty
containers, mixed and nested groups through depth four, byte boundaries,
u32 count truncation, both overflow conditions, and first-error ordering.
Four independently compiled source mutants alter fixed/dynamic byte selection,
`any` versus `all`, rounding by 32, and child traversal order. They fail 752,
584, 697 and 326 cases respectively. These controls test the corpus rather than
claiming runtime differential equivalence. Target integrity controls also reject
727 single-byte changes, three truncations and 26 changed table entries.

Two fresh module-harness objects are byte-identical. `comparison.json` retains the
raw object digest and full symbol-relative RELA fields for the two new helpers:
120-byte predicate and 1,254-byte normalizer versus target 158 and 411 bytes.
`fresh.hex` retains their unmodified compiler bytes, verified on every replay.
The source collapses two predicates and uses a different enum/Result layout.
These are **extent mismatches**, not aligned comparisons; zero identity credit,
no operand masks, no truncated/padded bodies, and no target byte transplantation.
Source relocations document recursion, tables, allocation and unwind edges;
their final placement and transitive identity are unresolved.

## Results and remaining gaps

`validation.txt` records passing doctor/verify, three existing crate tests,
reproduction and replay. The initial replay's fourth mutation selector failed
because rustfmt split the iterator chain; the selector was corrected and all
four controls then ran and rejected their mutants. No failure was bypassed.
Final verification initially rejected the added module export because preserved
evidence pins `src/node115-bridge-word-flatten/src/lib.rs`. That authored export
was removed, restoring the file exactly; no old manifest was altered. The new
module was rebuilt and all replay controls rerun using the packet harness.
Full-suite/catalogue validation remains coordinator-owned.

The implementation assumes valid finite token trees, normal allocation, and
native valid-token invariants. Primitive tag names follow the established ABI
mapping; the bytes directly establish tag numbers and operations. Native pointer
ownership, payload writing, allocation failure, stack exhaustion, panic metadata,
crate-root export, full encoder integration and whole-ELF identity remain open. Next: integrate the
normalized shape with the independently recovered sizing projection while
preserving native descriptor ownership and measuring the complete writer path.
