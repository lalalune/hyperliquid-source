# RE-009 #3923 · First map in an ABCI ready row

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4a9d2d9ef5. ABCI call path, shared foundation implementation.
Does the first map tested by the [drain](../RE-009-node115-abci-ready-drain/README.md)
use the pre- or post-deduplication length for its representation?

## Evidence

ELF virtual addresses. Each ring callback and both tree paths pass
the output of 0x2357040 to [0x2dafd30,0x2dafe59). The straight-line
instructions in [compiled.json](compiled.json) show the input and
output slots and the stores to the pending row. The ring output at
rsp+0xb0 reaches row +8 and +24. The tree uses rsp+0x1a8 instead.

| Timer FDE | Remap call | Builder call | Intermediate Vec |
|---|---|---|---|
| 0x24a8510 | 0x24a89a8 | 0x24a89bf | rsp+0xd0 |
| 0x24a7ef0 | 0x24a8388 | 0x24a839f | rsp+0xd0 |
| 0x239c8a0 | 0x239ceaf | 0x239cec6 | rsp+0xe0 |
| 0x239b320 | 0x239b92f | 0x239b946 | rsp+0xe0 |

At 0x2dafd51 fewer than two rows skip sorting. Lengths 2 through 20
select insertion sort. Larger inputs use slot 0x64e8640, which resolves
to 0x4f3b0f0. The call at 0x2dafd5e precedes the length reload at
0x2dafd6a. At most 64 survivors take the deque path with head zero
and a shrink request. More than 64 enter BTreeMap construction.
For example, 65 input rows with one duplicate key use the long sort
and still produce a deque. The compared deduplication helper swaps
equal rows before removing the duplicate. With stable sorting this
retains the last value for a key. The earlier [gossip study](../RE-012-node115-gossip-map-quorum/README.md)
observed the same ordering at another caller.

## Implementation and comparison

[ready.rs](ready.rs) supplies a private wrapper for 96-byte pairs.
The verifier reuses the MIT l1x module from RE-010-i3919-exchange-l1map-from-rows
with a 20-byte key and nine-word payload, and the allocator adapter from
RE-009-node115-abci-history-promote. The payload models size and alignment.
No specific Rust domain type is established. The two compilation units
base.rs and exch.rs are temporary probe inputs. The cdylib is never loaded.

| Complete FDE and object function | VA | Raw | Equal outside RELA |
|---|---|---:|---:|
| Map builder | 0x2dafd30 | 269/297 | 269/269 |
| Deduplication | 0x2318520 | 499/499 | 499/499 |
| BTreeMap collection | 0x23abf60 | 367/402 | 366/366 |
| Deque shrink | 0x24d0960 | 350/376 | 344/344 |
| Insertion sort | 0x26c75f0 | 403/407 | 403/403 |
| Vec collection | 0x22c8f60 | 386/417 | 385/385 |
| Tree bulk push | 0x1ce3230 | 3179/3287 | 3179/3179 |
| Shrink guard | 0x2488950 | 140/148 | 140/140 |

Two builds agree. One raw match, seven relocation-qualified matches
and zero unmatched among these eight FDEs (5,833 bytes). The two
insertion sort symbols share an object section and extent. The verifier
checks this alias and counts the function once. It follows the compiler
symbols from the builder to the other seven bodies. The original object
bytes, every four-byte PC32, PLT32 or GOTPCREL field with addend -4 and
each destination are retained. Explicit placement gives full equality.
It checks the comparison, copy and move imports, dynamic slots, bulk
push panic strings and source locations, CFI ignoring trailing zero
padding and five exception tables. The two register calls at 0x1ce3b5f
and 0x1ce3b88 use memcpy loaded at 0x1ce3b58.

Only two of 124 equal-size FDEs match the builder outside RELA.
The second has four different direct destinations and receives no
claim. No registry or gate change here. This shared function also serves
gossip, and the ABCI-specific result is its four timer handoffs.
Allocator and panic implementations, the large sort bodies, complete
CIEs, actual link layout and the full callers remain open. No vtable
identified in the compared functions. Next reconstruct the 2,501-byte
remap at 0x2357040 and establish when it skips rows.

## Controls and reproduction

Changing the tree threshold to include 64 changes byte 65. Removing
the equal-key swap gives a 376-byte deduplication function and 536-byte
parent. The LSDA-bearing comparisons reject one changed opcode and
a mutation to every displacement. [offline.log](offline.log) records
the commands and outcomes. Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 (59807616e, LLVM 22.1.2), from the repository root.

```sh
E=research/work-items/RE-009-node115-abci-ready-map
(cd "$E" && sha256sum -c MANIFEST.sha256)
python3 -B "$E/verify.py" --target artifacts/node/115/hl-node >work/replay19b.log
cmp "$E/offline.log" work/replay19b.log
python3 -B -m unittest tests.test_base_l1map_from_iter_115
make verify catalogue-check
```
