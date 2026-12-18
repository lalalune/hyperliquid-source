# RE-001 #3929 · Admission sort at 0x3de7110

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. Source baseline ea08a19031 plus the
[sibling queue](../RE-001-node115-evm-pool-queue/) in the parent tree.

## Evidence

The [admission packet](../RE-001-node115-evm-pool-insert/) left
0x3de7110..0x3de79e3 open at 1568 versus 2259 bytes. The
[object section](body.bin) now matches all 2187 bytes outside 18
compiler relocation fields and 2187/2259 bytes raw. It is the complete
STT_FUNC and FDE. No same-length FDE duplicates the raw target.
[records.json](records.json) retains source and target digests, target
bytes, both incoming transfers, linked operands, unwind data and controls.

At 0x4212486 admission calls through 0x64e8fc8 to 0x36e2350. At
0x36e2406 the latter calls 0x3de7110. The other reference is the
fallback jump at 0x424f385 from quicksort. In turn 0x3de7275,
0x3de76af, 0x3de7726 and 0x3de79cb call quicksort at 0x424eb60
via 0x64e9780. The recursive site at 0x424f089 shares that slot.
Counting reachability through both paths would duplicate one body.
This is a rust-core dependency. The seven provisional first-party
counts in [members.tsv](../RE-001-node115-evm-pool-queue/members.tsv)
stay unchanged.

The two five-entry u64 tables at 0x7be758 and 0x7be730 give offsets
128/120/136/152/136 and 80/96/96/96/96 into 352-byte items. Five
references to each reproduce from ascending nonce and descending fee
in the five-variant signed transaction model. This differs from the
priority queue's single descending nonce key. The fee field depends
on the variant and represents gas price or maximum fee in this model.
Type names and the actual build graph remain inferred.

## Compiled comparisons

[build.sh](build.sh) stages the existing admission implementation
with the sort and a Vec push in an upstream rlib. This exposes shared
instantiations across crate boundaries. ThinLTO with import instruction
limit 150 gives the inlined merge and indirect quicksort calls together.
The default build emits an out-of-line merge and 1584 bytes. Reversing
the fee order to ascending gives 2275. Both controls retain full
sections without scores. The limit is experimental.

Two independent builds reproduce six selected object hashes. The
verifier compares four previously registered compiler bodies and their
field types, offsets, addends and linked destinations against the
[insertion](../RE-001-node115-evm-pool-insert/) and
[filter](../RE-001-node115-evm-pool-filters/) records. The insertion
caller (589), small sort (780), quicksort (2136) and median (363)
reproduce those unlinked body hashes. The outer buffer allocator at
0x36e2350 still gives 238 against 258. Its earlier [layout match](../RE-002-node115-hashbrown-driftsort-layouts/)
uses different layout witnesses. No second credit for these comparisons.

## Discriminating two wrappers

Two further builds use four codegen units and retain the queue and
chronological sorts alongside admission. Chronological order is a
code generation control only. Three distinct compiler symbols now have
identical 258-byte unlinked bodies. All three have a displacement at
+183 for their own inner sort. The 2019-byte chronological child is
excluded. Following the other symbols identifies both call paths.

| Wrapper | Inner sort | Quicksort | Median | Small sort |
|---|---|---|---|---|
| 0x36e2350 | 0x3de7110 | 0x424eb60 | 0x435ee10 | 0x436c390 |
| 0x36fc1d0 | 0x3e61d00 | 0x42ee730 | 0x4360630 | 0x4376280 |

The paired build reproduces all ten bodies outside compiler fields.
Swapping the wrappers passes masked byte comparison but fails the
+183 destination test. The wrapper symbols are distinct. Their shared
Vec cleanup at 0x36ce9d0 remains a 194-byte mismatch in this build.
Only offsets 22 through 30 differ outside the fields. The target
forms base+16 at 0x36ce9e6 before both calls to 0x3d85960. The probe
passes the row base to Item cleanup instead. The check follows the
actual cleanup relocation even though other same-length drop bodies
exist. No wrapper registrations are changed.

Masks cover only zero compiler fields with addend −4 and width four.
Ten PC32 references select the exact tables. Four GOTPCREL calls use
the quicksort slot and four use the memcpy import at 0x64df508. The
checker rejects truncation, shifted bounds and one bit changed at every
byte, including each masked operand. The CIE agrees. Apart from pointer
fields and length the object FDE adds four trailing DW_CFA_nop bytes.
No LSDA is present. Whole-link placement, allocator, libc and exception
closure remain open. No progress edits or identity claim. Next test
whether a single build reproduces both complete sort paths and the
748-byte cleanup simultaneously.

## Cleanup control

A separate compile-only [decoder specialization](../RE-011-evm-context-seq-2fae280/)
for a vector of signed transactions, together with the two wire drop
witnesses from the admission packet, recovers the +16 adjustment.
Both three and four codegen units yield the same 194-byte vector body
outside link placement. Only the three-unit build has the matching
child. Both PLT32 fields at +49 and +145 select the same signed
transaction symbol. Its 748 bytes qualify at 0x3d85960 in the three-unit
build. The four-unit child instead qualifies at 0x4233530 (752 bytes).
The latter is a negative control for this call path. These tests
compare existing windows only and do not validate the decoder itself.

## Replay

From repository root, Linux x86-64, Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0. Use the two offline locked dependency
builds established by the queue packet. Rust 2024, 16 codegen units,
opt-level 3, overflow checks enabled, linker disabled. No execution of
captured artifacts or generated probes.

~~~sh
p=research/work-items/RE-001-node115-evm-pool-drift
bash research/work-items/RE-001-node115-evm-pool-queue/build.sh
bash "$p/build.sh"
python3 -B "$p/replay_drift.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_vaults_registry_i3925.py tests/test_byte_window_overlaps.py tests/test_mempool_txs_record_115.py tests/test_rust_core_p06_stable_sorts_115.py
make verify catalogue-check reproduce
~~~

Use --cache only after a fresh scan of this target. Regeneration uses
--write --register and make catalogue.
