# RE-001 #3929 | Who owns the shared observer and its two optional writers?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs with exclusive ends. The source and registry
snapshot is `8601f561946621fd1df781ba9520b7454db3a17d` plus the
[driver comparison](../README.md). Static parsing and offline builds only.

## Evidence

The [function owners table](../../RE-001-node115-function-owners/) calls
0x1548bb0 a Chrono lead because its only Location is datetime/mod.rs.
The constructor has 35 calls from 33 FDEs through slot 0x64e1020,
including three from 0x51c9cb0. The [call catalogue](../../RE-008-abci-step-observer-catalogue-115/)
identifies both node and general profiling clients. [Inventory replay](inventory115.py)
rechecks all 35 instructions and the slot against the ELF. The constructor
calls the clock twice, owns the name, initializes the ring and samples,
and is the only observed caller of the configured factor at 0x15474d0.
The date conversion at 0x1548c6b and its failure path explain the Chrono
Location. I propose one shared foundation constructor with inlined date
logic. Chrono source ownership of the entire constructor is unlikely.

Four unwind calls at 0x1548edf, 0x1548eec, 0x1548f20 and 0x1548f2a
go to 0x154f790. Its only other caller is 0x154f4c0, with a call at
0x154f515 on the field at +0x98, tail jump at 0x154f52b and cleanup
call at 0x154f53d on +0x148. [Rust](observer.rs) retains the observer
and RecordWriter drop functions in the same build. Removing RecordWriter
retention in the exploratory build allowed the compiler to inline more
cleanup. The linked observer constructor still differs (808 vs 909 bytes).
Its four cleanup calls all reach the rebuilt option drop. The 608-byte
layout is a witness. The exact pending counters, timestamp types and
source-level constructor remain uncertain. The factor is an external
Rust ABI boundary. Neither cdylib is loaded.

## Implementation and comparison

[Complete object, linked and target bodies](objects.json), [replay](compare115.py)
and [two-build result](compare.log). Each comparison uses one entire
STT_FUNC section against one FDE. Only four-byte PLT32 and GOTPCREL
fields with addend -4 and zero object contents are masked. Both ELF
images have their destinations checked, including the unwind import,
allocator, cleanup panic and Registration release slots. All 405 per-byte
low-bit flips, three truncations and three extensions fail. The three
LSDA ranges (76 bytes) and FDE payloads agree outside reference fields.
CIE and global unwind identity remain open.

| Target | Bytes | Raw object | Raw linked | Fixed | Fields | Fixed hits | Same destinations |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x154f4c0 observer | 144 | 118 | 118 | 112 | 8 | 9 | 1 |
| 0x154f790 optional writer | 182 | 146 | 150 | 146 | 9 | 2 | 1 |
| 0x154f5b0 registration | 79 | 63 | 63 | 63 | 4 | 31 | 31 |

The [transport counterpart](../../RE-012-i3911-a-pool/) runs from
0x4770650 to 0x4770830. The two options have identical fixed bytes but
select different record writers (0x154f2a0 vs 0x4770570) and different
registration copies (0x154f5b0 vs 0x47706e0). The 31 token candidates
are indistinguishable by destination vector. The parent selects the
instance. The local RecordWriter measures 266 vs 132 bytes at 0x154f2a0.
The existing separate comparison of that target does not close this
build's difference. Both optional-writer bodies are held as shared drop
glue here. The registry still assigns them to transport. No new window
credit for these controls. The outer observer drops and registration
drops remain shared dependencies.

## Proposed review counts

[Member and hold list](inventory.tsv) and [metrics](inventory.log).
Recheck the 10,328 first-party registry rows in the eight components
against their source hashes, target bytes and actual recorded masks.
Exclude the interior suffix 0x141b1ff of 0x141b1e0. Preserve the
[map review](../../RE-001-node115-client-map-removal/) exclusions and
reader assignments. Hold ten consensus cleanups, the two options, 18
later dependency assignments and six other-component assignments.
Follow changed registry allocations for two ABCI and three node-runtime
windows. Include the two driver-review additions and the common observer.
Compare physical FDEs once across all eight sections. Family identifiers
group similar instruction streams for review. Equal destination vectors
alone cannot establish type identity.

| Component | Candidates | Aligned here | Prior aligned only | Unequal extent | Placement only | Open |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Foundation | 6200 | 6079 | 1 | 11 | 0 | 109 |
| Serialization | 192 | 192 | 0 | 0 | 0 | 0 |
| Storage | 128 | 128 | 0 | 0 | 0 | 0 |
| Transport | 253 | 241 | 2 | 5 | 0 | 5 |
| Node runtime | 816 | 760 | 16 | 2 | 1 | 37 |
| Consensus | 728 | 686 | 7 | 1 | 0 | 34 |
| ABCI | 2190 | 2171 | 1 | 3 | 1 | 14 |
| Constants | 45 | 45 | 0 | 0 | 0 | 0 |
| **Total** | **10552** | **10302** | **27** | **22** | **2** | **199** |

The 10,302 include the driver constructor, 8,841 relocation-only in
total and 1,461 raw-equal. Of the raw rows, 921 have a prior candidate
or a source path containing `placed`. Their equality can reflect
target-derived placement. The flag is a screening rule and cannot
certify independent linkage for the rest. Prior-only rows retain
the older comparison level without fresh source-byte credit. A dash
in the component column excludes a row from these counts.

Every member has an observed incoming edge, relative pointer or entry
anchor. The generated edge file includes the sites, pointer addresses,
Locations, literals and outgoing edges. Per-component metrics list
count, bytes, distinct reference families, distinct unregistered
destinations beyond the review, unresolved references and indirect
sites before the status split. There are 1,302 distinct unregistered
destinations beyond the members. Some have packet-only comparisons.
The owner table adds 2,060 outside proposals and disagrees on 769
members. These leads, indirect targets and residual non-FDE code prevent
a complete denominator claim. Next resolve the two record writer
implementations and the 0x1548bb0 product and timestamp lowering.
No changes to progress or identity gates.

## Reproduce

From repository root, first run the parent packet's commands for the
scan, prior review and two locked builds. Same tools and offline inputs
including Git history. Python assertions must be enabled.

```bash
set -eu -o pipefail
p=research/work-items/RE-001-node115-driver-timing/observer
w=work/driver-timing
mkdir -p "$w/registry"
git archive 8601f561946621fd1df781ba9520b7454db3a17d research/byte-windows.json research/byte-windows | tar -x -C "$w/registry"
for x in a b; do
    bash "$p/build.sh" "$w/deps-$x" "$w/observer-$x"
    python3 -B "$p/compare115.py" "$w/observer-$x" | diff -u "$p/compare.log" -
done
python3 -B "$p/inventory115.py" "$w/registry" "$w/prior/review.tsv" "$w/snapshot" | diff -u "$p/inventory.log" -
cmp "$p/inventory.tsv" "$w/snapshot/inventory.tsv"
python3 -B -m pytest -q tests/test_abci_step_observer_{window,catalogue}_115.py tests/test_node115_scheduled_factor.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
