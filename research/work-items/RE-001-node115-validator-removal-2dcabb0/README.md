# RE-001 #3906 · Removing a validator vote from the wide map

Foundation, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 384836c2c7. Only the shared L1Map method at 0x2dcabb0 is new
here. The compare, search, tree, wrap and drop bodies are binding checks.
All addresses are ELF VAs.

## Observations

The FDE at 0xd94f10 covers [0x2dcabb0,0x2dcb03b). Scanning .text
for E8 rel32 calls and decoding from each candidate's containing FDE
gives one caller. At 0x28cf380 the function at 0x28cd7a0 stores the
first word of the key at stack +0x20 and copies another 168 bytes to
+0x28. It advances R12 by 0x4058. At 0x28cf3af it passes the output
at stack +0x130, the map and the key. The two subsequent calls at
0x28cf3bc and 0x28cf3c6 consume the output and key pointers in order.

On a tree, an empty root selects absence. The loop at 0x2dcabfe
uses node count +0xd1a, key stride 176 and key base +0x580.
A hit calls remove_kv. On the small representation the branch at
0x2dcabda goes to the deque search. A miss returns a leading word
of 0x8000000000000000. The ring path moves a 304-byte pair and
adjusts the shorter side. The result is 128 bytes. The extracted
key is dropped on both success paths. Neither path collects a
tree into a ring. This last fact distinguishes the specialization
from the generic narrow-row removal in the earlier vote probe.

| Direct Rust target | Compiled role | Raw | Outside fields |
| --- | --- | ---: | ---: |
| 0x1d6ac70 | ValidatorL1VoteAction ordering | 519/558 | 518/518 |
| 0x24ca9c0 | Deque binary search | 418/433 | 413/413 |
| 0x26dfbe0 | OccupiedEntry remove_kv | 192/240 | 192/192 |
| 0x2439e00 | Tree key drop | 70/82 | 70/70 |
| 0x24e44d0 | Wrapped ring copy | 622/657 | 621/621 |
| 0x2dff560 | Ring key drop | 70/82 | 70/70 |

The five calls from the deque search all lead to 0x24e9af0.
That ordering body matches 518/558 raw and 518/518 outside fields.
Its source hash equals the tree comparison's, but the jump tables
at 0x5ee9c0 and 0x5cd68c and the nested calls at 0x24e8f10 and
0x1d6a220 differ. The two key drops also use distinct ThinLTO
symbols with equal source hashes. The helper evidence in
[census.json](census.json) retains the separate destinations.

## Implementation and limits

[build.sh](build.sh) specializes the MIT [vote maps probe](../RE-001-node115-alt-vote-maps/)
with its [ordered keys](../RE-001-node115-alt-vote-ordering/).
It uses the existing entry limit divided by two for demotion.
This yields zero at 304 bytes. The value is a layout model from the
[typed tracker](../RE-008-alt-state-type-decoders/harness/state/l/src/votes.rs)
and [wide builder](../RE-001-node115-wide-vote-builders-2d9a9f0/).
[tracker.rs](tracker.rs) uses a three-word time, two quorum scalars,
a unit-key state map and stake map. Exact value fields, private names
and the general demotion threshold remain inferred.

Two clean offline builds produce one 1,163-byte STT_FUNC matching
1,129 bytes raw and all 1,127 bytes outside nine four-byte fields.
Six PLT32 operands name separate Rust symbols. Three GOTPCREL
operands select the memcpy GLOB_DAT slot 0x64df508. All addends
are -4. Writing only the nine resolved displacements into a temporary
copy gives full text equality. The stored source remains unplaced.
No other indexed FDE of that length qualifies among 23. Four library
units yield only 850 bytes. Both shifts and all 1,163 single-byte
low-bit changes fail when destinations are checked.

CIE, CFI, function extent and absence of LSDA agree for the main
function. The helper at 0x26dfbe0 has matching exception bytes at
0x22f7f4 and a personality reference through 0x64efa28. No indirect
call other than memcpy and no vtable or data reference appears in the
main function. Helper reference classes and jump table offsets are
checked, but recursive callees, relocated panic data, dynamic memcpy
selection and final ELF placement remain open. Next trace the
optional tracker cleanup at 0x2933d10. No gate change.

## Reproduce

Run at the repository root on x86-64 Linux with assertions enabled.
Use fresh output directories. Only compilation and static inspection
take place. The pinned dependency build uses the vote probe Cargo.lock.
The specialized rlib uses sixteen units and the ThinLTO link four.
[offline.log](offline.log) includes versions, hashes, relocations,
target bytes and the four-unit control. Exact symbol resolution uses
the original objects before demangling for display. A local LLVM
suffix on the second key drop differed across builds.

```sh
p=research/work-items/RE-001-node115-validator-removal-2dcabb0
for i in 1 2; do bash "$p/build.sh" work/vr80-$i; done
bash "$p/check.sh" work/vr80-1 work/vr80-2 >work/vote-repeat.log
cmp "$p/offline.log" work/vote-repeat.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

To regenerate, use `python3 "$p/compare_vote.py" work/vr80-1 --write`
then `python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`
and `make catalogue`.
