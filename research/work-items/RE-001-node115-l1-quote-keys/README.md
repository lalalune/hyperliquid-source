# RE-001 #3929 · Quote-token keys and the L1 inventory

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis of ELF virtual addresses with exclusive ends. Source and
catalogue baseline `b3cb0dcbab751c3ec8fcfe678eb7c0809c62bdc7`.
The [original graph](../RE-001-node115-l1-ownership/members.tsv) left
0x3d71740 open on paths from assets, exchange, action-wire and dispatch.
Which component should count it?

## Evidence

[callers.json](callers.json) records ten direct calls in ten complete
.text FDEs and no non-GOT address slots for the collector.
[owners.py](owners.py) rechecks their sites across all 135,313 ranges.
The [spot fee study](../RE-010-i11358-spot-send-fee/README.md) identifies
the map as quote_token_to_status. The [flag setters](../RE-004-i3908-b16-token-flag-maps/README.md)
and [collateral reader](../RE-010-node115-dex-disable-precedence/collateral-spans/README.md)
give independent paths to the same representation.

At 0x3d7175f tag 2 selects a pair of ring spans. The scanner advances
16 bytes, tests the byte at +8 and swaps spans on exhaustion. The tree
path instead calls 0x37c3570 and tests the returned value pointer's byte.
The first accepted key is loaded at 0x3d71844. The vector starts with a
32-byte allocation for four u64 keys. Later accepted keys reach 0x3d719af.
Exhaustion before a hit returns capacity zero, pointer 8, length zero at
0x3d717e2. The two paths have four separate comparisons to zero.

| Caller | Call | Incoming function | Proposed treatment |
|---|---|---|---|
| 0x2bec9d0 | 0x2becb69 | 0x2bedcb0 | assets, open |
| 0x54c5f30 | 0x54c6037 | 0x54c8980 | assets, open |
| 0x54c64a0 | 0x54c65a7 | 0x54c8710 | assets, open |
| 0x2bfc4e0 | 0x2bfc74b | 0x2bfd360 | assets, open |
| 0x54e46c0 | 0x54e492b | 0x54e9610 | already in assets, open |
| 0x54e50b0 | 0x54e531b | 0x54e6510 | already in assets, open |

The first three receive calls from registered asset setters. They reference
both asset Locations 0x64768d8 and 0x6476a30, take the code address of
0x3c49220 and branch to 0x3bf61d0. The other three are 2,541-byte fee
checks with the collector call at +619, the spot_meta.rs:119:33 Location
0x64768d8 and the same asset conversion, balance and risk calls. These
allocations are inferences. The fee checks cross dispatch and risk.
Comparing the last two linearly by instruction offset, length and mnemonic,
excluding call, jump and RIP-relative operand text, leaves two different
operands at +1667 and +1698. The state fields are +0x7d0 and +0x7c8
versus +0x1340 and +0x1338. They are distinct FDEs. This diagnostic is
never used as a byte mask. Hold the mixed callers 0x2bdf8f0, 0x54a9c70,
0x54b66b0 and the DEX path 0x4469de0 outside this allocation.

## Implementation and comparison

[spot.rs](spot.rs) uses the repository L1Map iterator over u64 and u8
stand-ins, filter, map and collect. The status type and original source
expression remain unknown. Additional users exercise tree iteration and
reserve. The allocator declarations follow the MIT margin-closure probe.
No Cargo graph or linked executable. [compare_keys.py](compare_keys.py)
compiles two fresh static archives with rustc 1.95.0, edition 2024, -O,
overflow checks, ThinLTO, 16 codegen units and LLVM import limit 50.
These are probe settings. With the default limit the collector has 1,074
bytes, including an inlined tree traversal.

Both builds give the same **alloc Vec SpecFromIterNested** symbol reached
from tokens. Count 0x3d71740..0x3d71a56 once under rust-alloc with assets
as the research allocation. No first-party byte credit. FDE 0x1260638 and
the object symbol agree on 790 bytes. [census.json](census.json) preserves
both byte streams, negative builds, helper results, CFI and LSDA. There
are 763 raw equal bytes and 762/762 equal outside the seven emitted
four-byte PLT32 or GOTPCREL operands with addend -4.

| Field offsets | Target binding |
|---|---|
| 132, 500 | 0x37c3570 tree iterator next |
| 270 | 0x64df480 → 0x6355830 malloc |
| 658 | 0x43bd910 reserve |
| 746 | 0x64df498 → 0x141e264 allocation error |
| 778 | 0x64df4a0 → 0x635de30 sdallocx |
| 786 | 0x63f0a50 PLT → _Unwind_Resume |

One bit flipped at every byte fails comparison or changes a destination.
Selecting status one keeps the extent but differs at +143, +210, +515
and +568. CFI agrees after removing record headers, PC and LSDA addresses
and terminal zero padding. The personality slot resolves to 0x5cad7b0.
LSDA bytes at 0x3072f4 agree. Reserve agrees outside three fields, including
two error bindings and finish_grow at 0x43bd550. Iter::next gives 440
versus 472 bytes in this build. Its existing registration does not resolve
that mismatch. Linked placement, helper closure, indirect calls and the
callers' own implementations remain open.

## Proposed counts and replay

Apply [delta.tsv](delta.tsv) by start to the [settled-fields inventory](../RE-001-node115-l1-settled-fields/members.tsv).
Four new open FDEs and the shared dependency are the entire delta.
The 8,749 first-party rows include 8,652 comparisons, 35 of which fail.
[owners.log](owners.log) shows reachability by direct branches, then code
addresses and data/vtable slots, then uncertain table tails. Those counts
precede removal of the collector. The remaining union is 3,146 unassigned
FDEs. Registry comparisons include unresolved shared-source and placement
questions. These counts are provisional. No identity or progress change.

| Component | Proposed | Raw | Relocation only | Different | Unequal extent | Uncompared |
|---|---:|---:|---:|---:|---:|---:|
| action-wire | 3970 | 716 | 3242 | 0 | 0 | 12 |
| action-dispatch | 690 | 29 | 599 | 3 | 0 | 59 |
| exchange | 722 | 247 | 466 | 0 | 1 | 8 |
| orderbook | 1121 | 314 | 804 | 0 | 0 | 3 |
| risk | 885 | 365 | 492 | 4 | 18 | 6 |
| assets | 715 | 120 | 586 | 0 | 1 | 8 |
| fees | 386 | 76 | 302 | 0 | 8 | 0 |
| vaults | 260 | 189 | 70 | 0 | 0 | 1 |
| Total | 8749 | 2056 | 6561 | 7 | 28 | 97 |

From repository root with pinned history, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and GNU ar. Neither the target nor probe code is executed.

```sh
p=research/work-items/RE-001-node115-l1-quote-keys
python3 "$p/compare_keys.py" >work/keys.log
cmp "$p/offline.log" work/keys.log
python3 "$p/owners.py" >work/key-owners.log
cmp "$p/owners.log" work/key-owners.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```

Next compare the 0x54c5f30 and 0x54c64a0 callers with their distinct
state fields and resolve the remaining tree iterator codegen difference.
