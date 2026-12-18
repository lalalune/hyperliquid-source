# RE-004 #3908 · Which histories does 0x44732a0 retain?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 57c27c2e0e. The [assets inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv)
and [residual ledger](../RE-001-node115-fde-residual-ledger-s3/residual.tsv)
place the 407-byte caller under assets. Only that FDE is newly registered.
The [spot refresh](../RE-007-node115-risk-spot-keyed-refresh/README.md)
identified another caller of the same map builder. This packet follows the
152-byte entry path and tests whether both levels use the same bound.

## Reproduce

Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. Run from the repository root with the LFS image present.

```sh
p=research/work-items/RE-004-keyed-retention-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2be2500 --stop-address=0x2be254c "$elf"
objdump -d -Mintel --start-address=0x44732a0 --stop-address=0x4473437 "$elf"
objdump -d -Mintel --start-address=0x3ec18c0 --stop-address=0x3ec1a17 "$elf"
objdump -d -Mintel --start-address=0x3674a40 --stop-address=0x3674b3a "$elf"
readelf -rW "$elf" | grep -E '64e78b8|64e78c0|64df4a0|64e4e70|64ee178'
```

[replay.sh](replay.sh) builds the locked dependencies of
`src/node115-risk-spot-keyed-refresh` offline. [keyed.rs](keyed.rs)
uses its IndexMap 2.7.1, Rayon 1.10.0, rayon-core 1.12.1 and
tikv-jemallocator 0.6.0 with the repository's MIT
[signed split](../RE-007-risk-spot-split/split.rs). It compiles twice per
profile with ThinLTO, optimization level 3 and overflow checks. Only the
independent Rust tests run. [offline.log](offline.log) records stdout of
`bash "$p/replay.sh" --write` during initial generation. Cargo warned about
vendored mutable static references and architecture cfg names.
Default replay compares both builds with the files in the packet.

## Observations

All ranges use ELF VAs with exclusive ends. The .text file offset is VA
minus 0x1000. [records.json](records.json) preserves FDE locations, complete
target bytes, object relocations, resolved addresses and raw comparisons.

* The caller at 0x2be250e loads R15 through RELATIVE slot 0x64e78b8.
  At 0x2be2529 it calls R15 with ESI from EBX, advancing by 0x510 each
  iteration. At 0x2be2546 the same bound goes to 0x3bfa110 via 0x64e78c0.
* In [0x44732a0,0x4473437), 0x44732d1 passes a stack output, state+0x2f8
  and a reference to the 32-bit bound to 0x3ceb880. The first word of
  the residual map selects a tree for signed minimum. The tree drains
  through 0x390e190. Nonzero ring capacity releases capacity times 24 bytes
  via 0x64df4a0. The returned 32 bytes replace the map, including on the
  cleanup path at 0x447341c before the resume through 0x63f0a50.
* The entry pointer and count come from +0x68 and +0x70. A second stack
  slot holds the bound for the parallel closure. The thread-state accessor
  0x5bbd780 and global fallback 0x64e4e70 supply the registry for the
  +0x208 load. The call at 0x4473405 enters [0x3ec18c0,0x3ec1a17).
  Its serial loop at 0x3ec1900 reloads the bound and calls 0x3674a40
  on entry+0x28, stepping by 0x98. Its split path calls 0x3b91cb0.
* [0x3674a40,0x3674b3a) calls 0x3cebeb0 at 0x3674a60, drains or frees
  the residual map, and installs the result. Both split functions have
  signed comparisons and retain equality on the returned side as detailed
  in the [split analysis](../RE-007-risk-spot-split/README.md).

## Implementation and comparison

The inferred operation keeps keys greater than or equal to a signed cutoff
in the outer map and then every account map. The Rust projection uses
`par_values_mut` over a map at +0x60. Passing the parallel iterator to an
inlined function before capturing the key reproduces the second spill.
Passing the whole state instead produced the same length with the spill
before the two slice loads. Names, the domain of the key, the 20-byte
account identifier and the meaning of each 16-byte value remain inferences.

| FDE start | Codegen units | Raw equal / size | RELA fields | Masked matches | Use |
|---|---:|---:|---:|---:|---|
| 0x44732a0 | 7 | 379 / 407 | 7 | 1 | Assets |
| 0x3ec18c0 | 7 | 315 / 343 | 7 | 1 | Rayon support |
| 0x3674a40 | 7 | 236 / 250 | 4 | 1 | Per-account support |
| 0x390e190 | 4 | 906 / 938 | 8 | 2 | Shared drain support |

[compare.py](compare.py) checks the complete symbols against the decoded
.text FDEs, allowing only four-byte object RELA fields, then requires exact
equality after each recorded placement. It checks decoded operands, the
caller's RELATIVE binding, the resume import and the helper links. For the
drain, two GOT loads feed calls through RBX. CFI comparison excludes link
addresses, personality placement and trailing zero padding. The LSDA bytes
match for all three functions with cleanup. The comparator rejects a bit
flip at every byte and a unit shift at each destination. The six tests
include wrapped rings, 31/32 tree thresholds, empty and single account
cases, mixed trees and rings and signed extrema. These are model controls.
No captured binary ran.

## Limitations and next question

Only one selected assets FDE is relocation-qualified. No raw-identical
function or additional copy is claimed. Seven units produce a 958-byte
drain versus 938. Four units reproduce the drain but emit 420 bytes for
the 343-byte Rayon helper. The split pair remains unmatched at 1417 and
1650 bytes in the respective builds versus 1572 each. The fallback registry,
worker scheduling, TLS offset and relaxation, full diagnostic paths,
personality, linked layout, remaining data and any vtables are open.
The Rayon panic literal and line/column agree. Its build path length
depends on vendoring. No acceptance gate changes. Next isolate the map
split conversion order and old-ring disposal in 0x3ceb880.
