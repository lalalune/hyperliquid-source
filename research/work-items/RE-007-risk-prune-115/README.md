# RE-007 #3916 · Spot user cleanup and genesis balances

Component `risk`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Can Rust reproduce the cleanup frame and unwind paths at `0x3bf6520`?
How does the genesis writer at `0x3bf9360` pass a 20-byte key to the inner map?

## Reproduce

At the repository root on Linux x86-64 with rustc and Cargo 1.95.0,
LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-007-risk-prune-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh"
elf=artifacts/node/115/hl-node
objdump -dw -Mintel --start-address=0x3bf6520 --stop-address=0x3bf6945 "$elf"
objdump -dw -Mintel --start-address=0x3bf9360 --stop-address=0x3bf958b "$elf"
```

[run.sh](run.sh) writes disposable build directories under `work/risk-prune`.
The two links per function use separate objects and shared offline Cargo
caches. The script pins [keyed refresh](../../../src/node115-risk-spot-keyed-refresh/Cargo.lock)
for IndexMap 2.7.1, Rayon 1.10.0 and tikv-jemallocator 0.6.0 and uses
[global-constants](../../../src/global-constants/Cargo.lock) with default
features. Only independent Rust tests run. The captured node is read statically.
Initial archive generation used `bash "$p/run.sh" --write`.

## Evidence

- Change types: non-ui
- Runtime logs: [offline.log](offline.log) records tool versions, input
  hashes, existing Cargo warnings, tests and comparisons. The
  [second checkout](alternate-root.log) records the report comparison
  after moving the vendored dependencies and rebuilding them from scratch.
- Proof of change: [records.json](records.json) preserves whole target
  ranges, instruction anchors, call sites, object relocations, payloads
  and unwind records. [bodies.bin](bodies.bin) contains two unmodified
  Rust object symbols. [helpers.bin](helpers.bin) holds the 14 local
  helper symbols compared in the same builds, including seven misses.
- Test results: six cleanup and seven writer/map tests pass. Cases
  include 31/32 and 64/65 boundaries, misses, wraparound, swap order,
  a last-byte key difference, empty context, later matches, repeated
  overwrites, zero, u64::MAX and preservation of adjacent maps.

ELF virtual addresses below have file offset VA minus 0x1000 in `.text`.
The complete FDE ranges and Rust STT_FUNC sizes agree, including cold paths.

| Target range | FDE | Instructions | Raw equal | RELA fields | Outside fields |
| --- | --- | ---: | ---: | ---: | ---: |
| [0x3bf6520, 0x3bf6945) | 0x1242630 | 224 | 998/1061 | 17 | 993/993 |
| [0x3bf9360, 0x3bf958b) | 0xe4f90c | 133 | 503/555 | 14 | 499/499 |

### Cleanup

The calls at `0x2be44ff`, `0x54aeca3` and `0x54bb52f` use slot
`0x64e7910` with receiver adjustment +0x80. The map starts at +0x370.
The parallel collector `0x3c6d7b0` reaches `0x3914f90` through
`0x3d9e390` and `0x3ebfb40`. Each 112-byte bucket begins with 80
bytes of state. Cleanup at `0x3ce9c80` precedes the membership scan.
The first map deletes rows where the OR of the first two value words
is zero. The third word is ignored in both deque and tree paths
(`0x454f73e`, `0x387782d`). Below 32 survivors the tree becomes a deque.

Selection requires both maps empty, both trailing words zero and the key
present in at least one 0x510-byte context row. A singleton compares the
20-byte key directly. The multi-entry path hashes it with a single
20-byte write. The key collection sorts and deduplicates, stores up to
64 keys in a deque and uses a tree above 64. The selected and original
counts go through `0x64e95e8` to [the diagnostic](../RE-015-node115-par-filter-map-warning/harness/pfm/src/lib.rs)
at `0x46dc2d0`. Above 20,000 selected entries it formats the large-result
message and checks configuration. The reconstruction assumes no visible
logging effect. Tests capture the two counts separately.

At `0x3bf66eb`, `0x4715d00` removes each selected address. On the
multi-entry path `0x3ed5f2a` decrements the count and moves the last
112-byte bucket into the removed slot. The missing-value marker
`0x8000000000000001` skips the drops. On a hit the two inner maps
use deque strides 32 and 24 or tree consumers. Key storage uses stride 20.

[prune.rs](prune.rs) adapts the [earlier probe](../RE-007-risk-spot-prune/README.md)
and [parallel map model](../RE-001-parallel-map-3c6d480/lib.rs).
The previous build produced 1,103 bytes, reserved 0x168 stack bytes
and had two panic-in-cleanup calls. Here the filter borrows the context
in `choose`, collects a map of keys to unit and gives its consuming
iterator to `drain_selected`. With ThinLTO, 32 codegen units and the
local hot threshold set to 350, the frame reserves 0x118 bytes.
The context slot at rsp+0x48 becomes iterator storage. The selection
at rsp+0x90 gives way to the removal result. All three panic-in-cleanup
calls and the 68-byte LSDA at `0x2f705c` now agree.

### Genesis user balances

Slot `0x64e7d38` is called at `0x55c9809`, `0x55ca5f9` and
`0x2c56249`. Each call is at +0x829 in its FDE, after the validator
at +0x110 and before the [existing-token writer](../RE-004-genesis-existing-115/README.md)
at +0x83d. This supports the roles in the [earlier study](../RE-007-i3916-risk-genesis-writes/README.md).

RDX supplies 32-byte rows with the amount at +24. Zero length in RCX
skips the outer map at RDI+0x4f0. Otherwise `0x3cccb60` and `0x3f18ca0`
look up or create an 88-byte value by the token in RSI. The user map
starts at offset zero. At `0x3bf9410` RDX takes the current row address
for `0x3cd71f0`. [genesis.rs](genesis.rs) and [borrowed.rs](borrowed.rs)
reproduce both the writer and this lookup with a borrowed key. Using the
ordinary by-value entry instead yields 597 bytes, with a stack copy of
the key. The two builds use the same temporary [L1Map](../../../src/node115-base/src/l1_map.rs)
source and inlining choices in [run.sh](run.sh). No repository source is rewritten.

On a miss, insert in the deque or tree. On a hit, compare before the
unconditional store at `0x3bf94fa` or `0x3bf943d`. Only changes reach
the state check at `0x64f01d8`. Input order makes the last value win.
The guard at `0x64f01c0`, Once slot `0x64df9f0`, vtable at `0x63fe250`
and once.rs location 219:20 agree in shape and role. The inert local
initializer models the width and force operation only. The bounds
message at `0x7c624d` matches. The location at `0x647dc88` names
`base/src/l1_map/entry.rs` 64:17, while this build names
`genesis/map.rs` 163:63. This writer has no LSDA.

## Implementation and comparison

[verify.py](verify.py) checks each compiler RELA field against a decoded
four-byte operand. The cleanup has ten PLT32 and seven GOTPCREL fields.
The writer has five PLT32, two GOTPCREL and seven PC32 fields. Addends
are -4 except for two +20 references to the state at cell+24.
Using the observed #115 bases in S+A-P yields 1,616/1,616 equal bytes.
The registry candidates use the original objects and 31 actual fields.
These are two relocation-qualified functions and zero raw-equal functions.
The check covers CIE and FDE instructions, resolving the personality,
initial PC and LSDA references separately. Each root is the sole
qualified body among respectively 30 and 48 same-length text FDEs.
Flipping each target byte separately, shifting each referent by one
and moving either range by ±1 all fail placement.

Moving Cargo dependencies changed eleven Rust name suffixes. The two
checkout builds still produced identical function and helper bytes.
The checker resolves original names before shortening LLVM and
anonymous labels for display. It compares reports across paths after
excluding only the terminal Rust hashes of those eleven named symbols.
The two distinct report digests and original spellings remain in the logs.

## Results and limitations

The same builds reproduce the following helpers outside their own fields.
Each is already registered elsewhere and receives no extra credit.

| Matched role | VA | Raw equal |
| --- | --- | ---: |
| Selection drop | 0x46ee9d0 | 163/171 |
| Second map drop | 0x3d0f040 | 163/171 |
| Iterator drop | 0x3d02c90 | 82/90 |
| Result diagnostic | 0x46dc2d0 | 319/383 |
| Outer entry | 0x3cccb60 | 719/756 |
| User entry | 0x3cd71f0 | 1069/1103 |
| Vacant tree insertion | 0x370eae0 | 271/295 |

| Unmatched role | VA | Rust / node bytes | Differences outside fields |
| --- | --- | ---: | --- |
| Parallel collector | 0x3c6d7b0 | 396 / 394 | Extent differs |
| Selected-key traversal | 0x39094e0 | 938 / 938 | 766 |
| Swap removal | 0x4715d00 | 932 / 550 | Extent differs |
| First inner traversal | 0x3905a40 | 938 / 938 | 769 |
| Second inner traversal | 0x390e190 | 958 / 938 | Extent differs |
| Vacant deque insertion | 0x4547210 | 253 / 254 | Extent differs |
| Default insertion | 0x3f18ca0 | 430 / 424 | Extent differs |

Names, original source types and opaque state meanings remain inferences.
No financial units, diagnostic effects, initializer behavior, transitive
helper closure, vtable identity, whole ELF equivalence or gate change
are claimed. Can a shared out-of-line key hash recover the 550-byte
swap-removal helper while preserving the cleanup match?
