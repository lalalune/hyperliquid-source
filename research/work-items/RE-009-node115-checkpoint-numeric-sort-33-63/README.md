# RE-009 · Node #115 checkpoint numeric sort composition for mixed height lists

Target Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`; base `0781ce04826eeefd89fe336cb8ea073be0c1de30`.

The [restore canonical-height packet](../RE-017-node115-restore-canonical-heights/README.md) links the local checkpoint path to a shared numeric sort but does not establish its 33–511-entry mixed-input result. The [prune path packet](../RE-017-abci-prune-path-115/README.md) supplies the conditional max-heap fallback. This packet composes the selected target-bound contracts for the missing range: prefix/small sorting [#5920](https://github.com/lalalune/hyperliquid-source/pull/5920), [#5921](https://github.com/lalalune/hyperliquid-source/pull/5921), [#5922](https://github.com/lalalune/hyperliquid-source/pull/5922), [#5923](https://github.com/lalalune/hyperliquid-source/pull/5923); pivot [#5926](https://github.com/lalalune/hyperliquid-source/pull/5926) and [#5932](https://github.com/lalalune/hyperliquid-source/pull/5932); partitions [#5927](https://github.com/lalalune/hyperliquid-source/pull/5927), [#5928](https://github.com/lalalune/hyperliquid-source/pull/5928); and recursion [#5929](https://github.com/lalalune/hyperliquid-source/pull/5929).

For a selected N=33..511 valid unsigned vector, a nondecreasing scan returns unchanged; a strictly decreasing scan uses the recorded vector-plus-scalar reversal; mixed input enters the partition worker with budget 2*floor(log2(N)). The cited contracts describe a median pivot, strict partition, the equal-prefix shortcut under its propagated lower bound, smaller recursive/tail slices, small-range sorting and zero-budget heap fallback. Assuming each cited contract, valid buffers, normal returns and no interfering mutation, this composition returns the same multiset in ascending unsigned order. Existing restore evidence separately reverses the rendered candidate rows, subject to its own formatting and filesystem assumptions.

This is a dependency-bound static composition, not independent verification of every cited packet, an execution of the target, evidence that a real checkpoint was selected, or a state-root match. The linked prerequisite PRs merged on 2026-11-09; the composition still depends on their scoped contracts. Zero-budget and small-range behavior in the synthetic model are assumptions backed by the cited evidence, not reimplemented target behavior.

On duplicate heights the old model could select an equal value at the wrong
address before partitioning. For N≥64 the model now preserves the called
helper's tie choice. The [pivot packet](../RE-009-node115-checkpoint-large-sort-ninther/README.md#which-address-wins-a-tie)
reproduces a mixed 64-entry input where the old first swap moved zero to slot
36; the captured caller's address calculation places it at slot 32. The
ascending multiset conclusion still holds.

## From 512 entries through checkpoint selection

At source revision `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`, the composition expanded the pivot sample only once. For 512 distinct heights `h[i] = (37*i + 13) % 512`, that model picked slot 504 (height 229). The recursive helper picks slot 256 (height 269). Both choices eventually yield an ordered list, so checking only the finished list misses the discrepancy. The first strict partition has 269 smaller words. The standalone verifier checks that boundary before checking the finished list.

The [pivot helper](../RE-009-node115-checkpoint-large-sort-ninther/README.md) already establishes the recursive sample and its tie choice. The additional question is whether the returned slot enters the same partition, budget and fallback paths for a large list. The following argument uses unsigned words in one valid, unchanged allocation with `8*N <= isize::MAX`, normally returning calls, and the previously established small-sort contract.

| Native path (ELF VA) | Why its contract still applies at and above 512 |
| --- | --- |
| Initial scan, `0x15504d0..0x155062b` | The scan compares 64-bit neighbors. A complete nondecreasing run returns unchanged. A complete strictly decreasing run reverses four pairs per vector iteration and finishes the remainder one pair at a time. Under the allocation bound, the mask at `0x1550570` rounds the half-length down to a multiple of four. Mixed input starts with a null predecessor and twice the unsigned floor log2 of the length. |
| Sample and handoff, `0x1550751..0x15507b6`, `0x1550840..0x1550867` | Every length of at least 64 with remaining budget uses the same call. Within the helper each level divides the step by eight. The previously bounded in-range address returns to the caller, which subtracts the base, decrements the budget once and swaps that word to the front. The caller makes no further choice based on sample depth. |
| Strict partition, `0x1550867..0x155097f` | Both the paired loop and its scalar tail compare unsigned words to the pivot. Each step fills the previously vacated slot from the prefix boundary, inserts the next word there and increments the count precisely for a smaller word. The saved second word closes the rotation. Thus exactly k words precede the pivot and the multiset is preserved. The loop ends at the 64-bit end pointer. The left k words inherit the old lower bound. The right N−k−1 words inherit the placed pivot as a lower bound. |
| Equal-prefix route, `0x15507b6..0x1550840`, `0x15509a0..0x15509d0`, `0x1550710..0x1550751` | If the prior lower bound is at least the sampled pivot, they must be equal because the sample is a member of the range. The alternate rotation includes equals. It skips exactly the equal prefix and pivot, then clears the bound before continuing with the strictly greater suffix. |
| Leaves and termination, `0x1550703`, `0x15509e4` | Every partition discards at least one slot and each child gets the decremented budget. Below 33 words the [small-sort contract](../RE-009-node115-checkpoint-small-sort-integration/README.md) applies. At zero budget the relocated jump selects `0x1550630`: its descending construction sifts the larger child into each parent of a max heap. Each subsequent root exchange fixes the maximum at the right of the remaining range. The initial counter `N + floor(N/2)` and child indices fit under the stated allocation bound. |

Induction on the shorter child lengths gives ascending order with multiplicity for mixed input. The [restore path](../RE-017-node115-restore-canonical-heights/README.md) renders the heights in decimal and reverses the rows. In a stable directory the [discovery consumer](../RE-009-node115-checkpoint-discovery/README.md) therefore visits qualifying canonical paths in descending numeric order. Multiple spellings of an admitted height can yield the same path more than once. The on-disk test exercises discovery and exact selection with 513 directories near `u64::MAX`, an alias and a height missing its completion marker. Payload decoding, replay and state-root validation remain separate.

Run these from the repository root:

```sh
python3 -B research/work-items/RE-009-node115-checkpoint-numeric-sort-33-63/verify_large.py
cargo test --offline --locked --manifest-path src/node115-checkpoint-discovery/Cargo.toml
```

The verifier binds four complete indexed unwind ranges and resolves the heap relocation. It compares the conditional sort model and the forced zero-budget path with independent unsigned ordering on 45 cases spanning 511–8,193 words, including the next pivot-depth transition at 4,096. The directory test runs the source-built Rust consumer. Neither check executes the captured ELF.

## Reproduce

GNU objdump 2.45 and LLVM objdump 23.1.4 agree on 72 selected spans. Python authenticates target identity, FDEs, selected dispatch and recursion edges, then tests a conditional model for ordering, multiset and propagated bounds on 7,185 duplicate-rich 33–511-word inputs and boundary cases. The model uses the cited small-sort contract and a max-heap implementation at zero budget and does not execute captured target bytes.

```sh
PYTHONPATH=tools python3 -B - <<'PY'
import csv
import hashlib
from pathlib import Path
import struct
from elf_index import unwind_index
from fde_extents import eh_frame_records

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sections, header = unwind_index(data)
_, fdes = eh_frame_records(data, sections)
indexed = {(row["start"], row["fde"]) for row in header}
bounds = {(row["start"], row["end"]) for row in fdes if (row["start"], row["fde"]) in indexed}

def elf_bytes(section_name, address, size):
    section = next(row for row in sections if row["name"] == section_name)
    displacement = address - section["address"]
    assert 0 <= displacement <= displacement + size <= section["size"]
    offset = section["offset"] + displacement
    return data[offset:offset + size]

with Path("research/work-items/RE-009-node115-checkpoint-numeric-sort-33-63/instructions.tsv").open() as handle:
    rows = list(csv.DictReader(handle, delimiter="\t"))
spans = {}
for row in rows:
    start, end, address = (int(row[key], 16) for key in ("fde_start", "fde_end", "va"))
    raw = bytes.fromhex(row["bytes"])
    assert address not in spans
    assert (start, end) in bounds and start <= address < address + len(raw) <= end
    assert elf_bytes(".text", address, len(raw)) == raw
    spans[address] = raw

def rip_target(address):
    raw = spans[address]
    return address + len(raw) + struct.unpack_from("<i", raw, len(raw) - 4)[0]

section = next(row for row in sections if row["name"] == ".rela.dyn")
relocations = {slot: (info, addend) for slot, info, addend in struct.iter_unpack(
    "<QQq", data[section["offset"]:section["offset"] + section["size"]]
)}

import random
from collections import Counter
assert len(spans)==72
def short(a):
 raw=spans[a];return a+len(raw)+struct.unpack_from('<b',raw,len(raw)-1)[0]
assert rip_target(0x1550536)==0x15506d0
assert rip_target(0x1550703)==0x14c6420
assert rip_target(0x1550753)==0x15509d0
assert rip_target(0x1550846)==0x1550340
assert rip_target(0x1550853)==0x15507b6
assert rip_target(0x1550965)==0x15506d0
assert rip_target(0x1550974)==0x1550751
assert rip_target(0x15509e4)==0x64e10b8
assert relocations[0x64e10b8][1]==0x1550630
import sys
sys.path.insert(0, 'research/work-items/RE-009-node115-checkpoint-numeric-sort-33-63')
from verify_large import entry, rotated_partition, walk
rng=random.Random(115);cases=0
for n in range(33,512):
 for _ in range(15):
  v=[rng.choice((0,1,2,2**63,2**64-1)) for i in range(n)]
  a=entry(v);assert a==sorted(v) and Counter(a)==Counter(v);cases+=1
 asc=list(range(n));desc=asc[::-1]
 assert entry(asc)==asc and entry(desc)==asc and walk(desc,None,0)==asc
v=[1,1,0]+[2]*30
a,k,p=rotated_partition(v,0,True)
assert not all(x<p for x in a[:k]) # wrong comparison violates strict partition
for addr in (0x1550536,0x1550965):
 bad=bytearray(spans[addr]);bad[-1]^=1
 assert bad!=elf_bytes('.text',addr,len(bad))
print(f'{len(spans)} authenticated spans and {cases} conditional sort models pass')
PY
```
