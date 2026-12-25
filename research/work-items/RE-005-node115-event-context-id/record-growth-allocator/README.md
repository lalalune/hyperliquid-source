# RE-010 #3914 · Ledger append through the allocator

Linux x86-64 l1-shared. Node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 60fa99509862afd840a81509cffcf10c791e2511.

## Reproduce

From repository root, Python 3.12.3 with pyelftools 0.33, rustc and
Cargo 1.95.0, Ubuntu GCC 13.3 and binutils 2.42. Cache the locked
crates first. Use fresh relative output paths. Static only.

```sh
set -e
d=research/work-items/RE-005-node115-event-context-id/record-growth-allocator
mkdir -p work
for i in 1 2; do
    bash "$d/replay.sh" "work/ledgerjem$i" > "work/ledgerjem$i.log"
    cmp "$d/offline.log" "work/ledgerjem$i.log"
done
```

## Evidence

The [earlier append](../record-growth/offline.log) reached a 175-byte
finish_grow against a 233-byte FDE. The [new build](build.sh) retains
that ledger rlib and links a ThinLTO probe using tikv-jemallocator 0.6.0
with profiling and stats. This tests a build hypothesis. The probe
takes addresses to keep the append and reserve paths live.

[Raw log](offline.log) shows the RELATIVE slot at ELF VA 0x64ebbd8
from 0x51ca538 and the equivalent linked append call. The complete
100-byte grow_one at 0x5962a80 matches 95 raw and 92/92 outside its
direct call and error slot displacements. The former reaches 0x5963650
and the latter resolves to handle_error in both images.

## Implementation and comparison

Two identical logs. FDE 0xfbb39c covers [0x5963650,0x5963739).
One normalized-only finish_grow, 221/233 raw and 217/217 outside four
GOTPCREL disp32 fields at +111,+125,+168,+179. Each FF15 resolves via
RELATIVE to the same named probe symbol as the independent
[RE-002 placement](../../RE-002-node115-jemalloc-source-link/README.md).
The replay compares all four target FDEs to retained RE-002 linked
bytes and checks probe symbol sizes. It does not assume probe C body
identity. Truncation and one bit change per byte fail either comparison
or destination resolution.

For this layout R8D=8 and R9D=248 at the grow_one call to finish_grow.
A nonoverflowing positive request is at least 992 bytes. Both alignment
tests therefore take the ordinary path. Zero capacity selects malloc at
0x5963701. Nonzero capacity selects realloc at 0x59636cb. The other two
edges are present in the generic helper only. All return to the null
test at 0x5963707.

## Results and limitations

This connects the ledger build to existing foundation window
node115-coll-w12-5963650. No registration or gate requested. No claim
about runtime allocation, global allocator configuration, the complete
recorder or final ELF. Next connect the three record constructors to
the same owned vector and verify copied field positions across growth.
