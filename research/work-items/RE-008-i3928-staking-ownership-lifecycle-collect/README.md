# RE-008 #3928: lifecycle 48-byte owning collector

Component: staking/validator lifecycle. Sole target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b659f4b9efc79b7f76fd80ae79360d08b696bdea` (coordinator/w10).
Independent MIT harness; Rust std and vendored allocator retain upstream licenses.
Static target inspection only; only authored Rust executes.

## Selection and scope

The existing lifecycle-btreemap-from-vecdeque packet explicitly leaves collector
`0x3db7f00` unmatched. Current root registry and every declared shard contain no
window for it. Its sorting callee `0x36eb580` is already registered. Both ring-growth
functions considered first are already registered and were rejected as duplicate
work. Catalogue seed-candidates has no inferred address seeds. This selection uses
actual FDEs and decoded calls, not inventory or literal interpretation.

This is distinct from worker 35's prior 41-byte collector `0x3db11a0` at commit
`6637502e9130cd086d494bef6f64c53619bf95bc`. That saved packet is absent from this
coordinator snapshot; its evidence is preserved in Git and not overwritten.
The new harness adapts its licensed probe/comparator to a different FDE, row layout,
caller chain and allocation bound, and adds unwind metadata comparison. No former
result is credited again. Changes are confined to this new directory.

## Observations

All addresses are ELF VAs, ends exclusive. The actual FDE is
**0x3db7f00..0x3db81ce, 718 bytes**, file offset `0x3db6f00`.
`original.txt` retains this complete bounded disassembly, and `observations.json`
pins the full target digest, FDE, CFG, helper bindings and two incoming witnesses.
Both witnesses are decoded from their containing FDEs:

- Lifecycle `0x3c3d480..0x3c3f412`, call `0x3c3eddf -> 0x387d5c0`.
- Tree conversion `0x387d5c0..0x387d75b`, call `0x387d5ec -> 0x3db7f00`.

The collector consumes capacity/pointer/head/length at input offsets 0/8/16/24.
`0x3db7f13..0x3db7f28` computes a 48-byte stride and rejects lengths greater
than **0x2aaaaaaaaaaaaaa = floor(isize::MAX/48)** before allocation or row reads.
The zero-length output uses aligned dangling pointer 4 and capacity 0. Allocation
failure supplies alignment 4; capacity overflow supplies 0 to handle_error.
Three 16-byte loads/stores move each complete row. The tail loop and wrapped
prefix loop preserve logical order; the latter has a remainder and four-row loop.

`0x3db816d..0x3db8182` tests old capacity, frees capacity*48 bytes with flags 0
when nonzero, then publishes the new capacity/pointer/length. Consequently an
empty iterator retaining an allocation still releases that allocation. No element
destructor, sorting, key comparison or tree construction occurs in this body.

The LSDA at `0x30ca38` has bytes `ffff010a2c06a70500329c050000`:
relative call-site `(44,6,679,0)` sends the handle_error call at `0x3db7f2c`
to cleanup `0x3db81a7`; `(50,668,0,0)` has no landing pad. Cleanup conditionally
frees the old capacity/pointer and resumes unwinding. This states the encoded
exception contract, not that the allocator/error handler actually unwinds.

## Source comparison and controls

`probe.rs` collects a `VecDeque::IntoIter<([u8;20], Value)>` into a Vec.
Value is a repr(C) 28-byte, alignment-4 stand-in (six u32s, bool, three bytes),
following the caller packet's layout. Original application type/name remains
unknown. The resulting 48-byte row has no padding; tests check all field values.

Pinned Rust 1.95.0, release opt-level 3, ThinLTO, overflow checks enabled,
`--emit-relocs`, existing repository tikv-jemallocator 0.6.0 vendor dependencies,
`--offline --locked --jobs 2`. No downloads or target execution. Each replay
builds twice in fresh ignored work directories and runs both authored binaries.

The complete source function is compared without instruction masks after applying
only its five actual linker relocations with S+A-P:

| Offset | Kind/addend | Symbol | Target binding |
| --- | --- | --- | --- |
| 46 | GOTPCREL/-4 | raw_vec::handle_error | slot 0x64df498 -> 0x141e264 |
| 72 | GOTPCREL/-4 | _rjem_malloc | slot 0x64df480 -> 0x6355830 |
| 638,706 | GOTPCREL/-4 | _rjem_sdallocx | slot 0x64df4a0 -> 0x635de30 |
| 714 | PLT32/-4 | _Unwind_Resume | PLT 0x63f0a50, checked dynamic import |

Bindings follow established allocator/import roles, never a byte search. No
captured bytes are inserted into compiled objects. Raw and placed body hashes,
equality counts, relocation records and test output are retained in offline.json.

Unwind comparison initially failed exact equality: the source FDE contains four
extra trailing DW_CFA_nop bytes. Replay requires precisely that difference and
uses the existing parser's padding classification. CIE (personality pointer
normalized by symbol), personality, range, LSDA and types agree; the CFA program
agrees after removing only those four verified padding bytes. This is not raw
FDE identity. Original mismatch is retained in validation.txt.

Boundary tests cover 18 capacities through 128, every head/live length, empty
retained buffers, full/wrapped buffers, 63/64/65, prefix remainders 0..3 and partial
front/back consumption. The oracle constructs expected rows from logical ordinals.
Allocation-limit arithmetic is checked without allocating huge buffers. Invalid
native descriptors are never constructed. Comparator controls bypass target hashes:
every non-relocation byte changed separately, five wrong bindings, truncated and
extended bodies fail. Unwind controls alter every canonical CFA/CIE/LSDA byte and
range/personality/type fields. These test checker sensitivity, not execution of
corrupted target instructions or exception injection.

## Replay and validation

From repository root, with no arguments:

```sh
python3 -B research/work-items/RE-008-i3928-staking-ownership-lifecycle-collect/replay.py
(cd research/work-items/RE-008-i3928-staking-ownership-lifecycle-collect && sha256sum -c MANIFEST.sha256)
git diff --check
```

Python 3.12.3, Capstone 5.0.7, pyelftools, NumPy, existing Image/FDE and unwind
parsers (hashes recorded), binutils 2.42. Default replay changes no tracked file;
`--record` explicitly generates observations/disassembly/results. Transient logs
and binaries live under `work/worker35-lifecycle/`.

`make -j2 doctor verify > work/worker35-doctor-verify.log 2>&1` was run before
edits. Doctor reports analysis_ready=true. Verify authenticates target/signatures
and imports, then fails on the existing packet digest mismatch
`src/clearinghouse/src/margin_tiers.rs`. This is not bypassed or repaired here.
The final full-suite/catalogue check belongs to the coordinator. No inventory or
literal interpretation changed, so make reproduce is not applicable.

Both fresh builds: **698/718 raw bytes equal; 718/718 after five relocations**.
Each passes **52,615 cases, 19,070 wrapped rings, 1,769,832 full-row comparisons**,
698 non-relocation byte controls, five binding controls, two extent controls and
101 unwind controls. The two build reports agree exactly.

## Limits and next question

One complete collector comparison closes a concrete missing dependency of the
lifecycle conversion. No registry or gate changes; no full staking identity claim.
Allocator implementation, error-handler behavior, original type identity, exact
raw unwind records, all callers, caller relocation closure, sorting/tree integration,
and whole-ELF identity remain separate. Next: close the tree constructor's allocator
and sorting/data bindings using this now source-produced collector, retaining its
ownership and exception boundaries.
