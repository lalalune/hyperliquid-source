# RE-011 #3918: storage allocation result and physical capacity

- Component: evm; worker 33; independent MIT Rust and static evidence.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `64564708b`; refreshed main `19f8801cc` before finalization. Prior
  branches/packets are preserved. No source, registry or gate changes.
- Status: complete valid-input allocation-helper **boundary contract** comparison,
  storage-specific bounds and failure ownership proof. Not machine-code identity,
  an allocator implementation, or target execution/emulation.

## Gap and overlap

The three earlier worker-33 packets establish row movement, key/probe
compatibility and compaction. Their remaining question is the storage-specific
allocation result/error contract. `RE-011-warm-table-growth-115` describes the
shared helper using Python and a target evaluator for other row layouts. This
packet neither runs that evaluator nor repeats its map/set migration claim.
Searches of all branch history, current packet READMEs, src and byte-windows
found no Rust reconstruction or registered comparison for `0x3ed8040` or
`0x3ee1680`. The catalogue identifies the EVM scope and the seed catalogue has
no candidate addresses. Fetched-main changes contain no overlapping packet.

New `helper.rs` reconstructs the entire reachable allocation helper contract
using checked Rust arithmetic, symbolic allocation-relative result words,
and explicit allocation/memset/error events. It is compared to a separately
written unbounded-integer specification, with static target binding across the
complete callee and both caller FDEs. It closes the 104-byte storage admission
limit and the failure/publication boundary, not the migration loop.

## Evidence

All addresses are original ELF VAs, mapped through file-backed sections.
`observations.json` records actual decoded FDEs, complete body hashes, all direct
CFG edges and calls for helper `[0x3ed8040,0x3ed81ec)` (428 bytes), reserve
`[0x3ee1680,0x3ee1cb6)` and entry `[0x3ed6d80,0x3ed6edc)`. All direct branch
edges land on decoded instruction boundaries. `selected-disassembly.txt`
retains instruction bytes for the whole small helper and selected caller slices;
no trailing whitespace, normalization or byte transplantation.

The helper ABI is `(out: RDI, row_size: RSI, requested_capacity: RDX,
infallible: CL)`. Reserve supplies its stack at rsp+24 and row_size=104 at
`0x3ee16de..0x3ee16eb`. The helper writes a result union:

| Outcome | Defined result words | Observable boundary |
| --- | --- | --- |
| Success | `[allocation+control_offset, B-1, full_capacity(B), 0]` | malloc(total), then memset(control, 255, B+16) |
| Capacity overflow, mode 0 | words 0 and 1 are zero | no allocation |
| Null allocation, mode 0 | `[0, 16, total, unspecified]` | one failed malloc; no memset |
| Capacity overflow, mode nonzero | no normal result | panic slot `0x64df6b8` |
| Null allocation, mode nonzero | no normal result | allocation-error slot `0x64df490`, RDI=16, RSI=total |

The early capacity-overflow path clears only 16 output bytes. Other overflow
paths may also store a scratch value at +16. Therefore neither +16 nor +24 is
a defined CapacityOverflow payload. The Rust contract deliberately omits these
words; it does not promise zeroing all 32 bytes.

Reserve loads the first three words at `0x3ee16f0..0x3ee16fa`. A zero first
word branches to `0x3ee18d1`: word 1 becomes RAX, word 2 remains RDX, followed
by the epilogue. Thus `RAX=0` means capacity overflow (RDX unspecified), while
`RAX=16,RDX=total` means allocation error. Success returns the distinct
`0x8000000000000001` sentinel. There are no explicit memory writes in the
pre-helper caller slice, and the helper result address is stack-local. The
failure continuation has no memory writes/calls and cannot reach publication
or old-storage release. This proof assumes normal ABI behavior at external
allocation boundaries; it does not assume success and then hide errors.

The actual entry caller supplies ECX=1 at `0x3ed6ec9`, additional=1, and the
table seed pointer. It does **not** inspect RAX after reserve: it restores key
and table arguments and resumes entry handling. Its continued execution is
valid only after success; overflow/allocation failure takes the nonreturning
handler boundary. This is a specific caller contract, not a claim that every
caller of reserve is infallible.

## Arithmetic and source comparison

For requested capacity C, B is 4 for C<4, 8 for 4..7, 16 for 8..14;
otherwise C must be below 2^61 and B=next_power_of_two(floor(8*C/7)).
The full helper's reciprocal-multiply/BSR sequence is retained. Replay compares
its arithmetic expression to division and power-of-two rounding at boundary
inputs, without interpreting target instructions or running its CFG.

`control_offset=align_up(B*row_size,16)` and `total=control_offset+B+16`;
all arithmetic must fit u64 and total must not exceed `2^63-16`.
Since B>=4, total>=20 even for zero-sized rows: the helper's zero-size-result
and mallocx branches are unreachable for admitted inputs. Both are retained
in the full disassembly; the source models all reachable branches, not these
dead branches or corrupted arguments. Allocator implementations are unresolved.

For storage row_size=104 and power-of-two B>=4, no alignment padding remains:
`control_offset=104*B`, `total=105*B+16`. The greatest admitted B is **2^56**;
2^57 already exceeds the limit. Therefore the greatest admitted requested
capacity is **7*2^53 = 63,050,394,783,186,944**; its successor rounds to the
rejected B=2^57. Maximum layout size is 7,566,047,373,982,433,296 bytes.
These are arithmetic admission limits, not feasible allocations or promises
that malloc succeeds. The last reverse-indexed row starts at allocation base;
controls and their extra 16 bytes end exactly at the layout boundary.

`helper.rs` emits a semantic result/event tuple. Success compares mask, relative
control pointer, total size, growth, initialized-control length and two events;
errors compare their discriminant, defined words and event count. Item count
zero and memset value 255 are statically bound. Two fresh Rust builds produce
identical executables and agree on **39,808 cases**, including both modes and
allocator results, 16 strides, every small capacity and neighbors of powers of
two and 7/8 boundaries through u64 limits. The input/output hashes are retained
in `results.json`; fixtures are regenerated deterministically, not dumped.

Two Rust unit tests add all 55 storage bucket classes B=2^2..2^56 against
`std::alloc::Layout`, row/control endpoint checks, the maximum and successor,
and exact result/error tuples. Five compiled source mutations are rejected:
small-table threshold, 14/15 transition, signed layout limit, mirror length,
and allocation-error discriminant. These are semantic checks after authenticating
the original binary, not whole-file hash rejection controls.

## Replay and validation

From repository root, no arguments, no tracked-file writes:

```sh
python3 research/work-items/RE-011-i3918-evm-ownership-alloc-result/replay.py
sha256sum -c research/work-items/RE-011-i3918-evm-ownership-alloc-result/MANIFEST.sha256
```

Requires pinned rustc 1.95.0, Python 3, Capstone 5.0.7 and pyelftools. Compiler
commands are `rustc --edition=2024 -O -C codegen-units=1 helper.rs -o <temp>`
and `rustc --edition=2024 --test helper.rs -o <temp>`. No Cargo graph or network
is needed; builds and only independently authored executables run sequentially
under temporary `work/` paths. `--record` explicitly regenerates the compact
retained outputs and is not used by default replay. Tool output is in checks.log.

`make doctor verify >work/worker33-round7/doctor-verify.log 2>&1` passed.
Focused default replay passed after record generation. Full suite/catalogue
remain coordinator-owned. No literal/inventory analysis changed; `make reproduce`
is not applicable. No target runtime or full Rust/target byte comparison is
claimed; raw/normalized matching counts are not measured and no masks are used.

Initial negative-control run failed because replacing C<15 with C<14 is
behaviorally equivalent at C=14 (both select B=16). That failure is preserved
in `initial-control.log`; changing it to C<16 gives the actual counterexample
C=15 (16 instead of 32 buckets) and all five controls then pass. An exploratory
vendor lookup used a documentation-relative nonexistent path, then located the
source under src; no build or proof depends on that lookup.

## Remaining gaps

No gate request. Abstract fresh/null allocation outcomes and nonreturning error
handlers are assumptions, not reconstructed allocator/panic bodies. The new
Rust helper has semantic comparison, not complete machine-code identity. Other
reserve callers, full growth-loop reconstruction, external memmove/memset
implementations, runtime seed initialization and whole-component/ELF identity
remain open. Next bind a complete source-built storage growth helper to this
result contract and the earlier row/probe preservation evidence.
