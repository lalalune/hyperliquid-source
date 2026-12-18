# RE-004 #3908 · Existing-token genesis balance writes at 0x3bfbef0

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline ba7c4626f7. One relocation-qualified assets window. No gate change.

The [assets inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv)
lists a 517-byte bracketed residual. The [genesis study](../RE-007-i3916-risk-genesis-writes/README.md)
established ordered writes and the input roles. This comparison includes the
actual hybrid map paths and the shared cell access. The neighbouring user
balance writer and the enclosing action are outside this claim.

## Reproduce

Run from the repository root on x86-64 Linux with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2).

```sh
p=research/work-items/RE-004-genesis-existing-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3bfbef0 --stop-address=0x3bfc0f5 "$elf"
objdump -d -Mintel --start-address=0x4546250 --stop-address=0x454635f "$elf"
```

[replay.sh](replay.sh) builds [genesis.rs](genesis.rs) twice as a Rust
library with edition 2024, opt-level 3, overflow checks and 16 codegen
units. This primary comparison uses only std and the repository's
node115-base L1Map source. It removes the inline(always) attributes
on VacantEntry::insert and OccupiedEntry::into_mut from a temporary copy.
Only the compiled tests run. [offline.log](offline.log) retains stdout with tool
versions, input digests and comparisons. Cargo emitted two check-cfg warnings in tikv-jemallocator. Initial generation used
`bash "$p/replay.sh" --write`. Normal replay checks both builds against
[bodies.bin](bodies.bin) and [records.json](records.json).

## Evidence

Addresses are ELF VAs, with file offset VA minus 0x1000 for .text.
[verify.py](verify.py) checks the FDE at 0xe4fb58 for
[0x3bfbef0,0x3bfc0f5). Calls at 0x55c981d, 0x55ca60d and 0x2c5625d
use the RELATIVE slot 0x64e7d40. These are three checked examples.

* RCX zero skips the loop before the outer lookup. RDX supplies
  16-byte key/amount rows. The outer map is at RDI+0x4f0. Each iteration
  uses RSI's original token with 0x3cccb60, then calls 0x3f18ca0.
  The latter initializes an 88-byte value on a miss. The inner map is
  selected by adding 32 to the returned address at 0x3bfbf8e.
* A missed inner key at 0x3cd0da0 takes ring insertion 0x4546250 or
  tree insertion 0x370f210. Both paths advance without touching the
  guard. On hits the instructions at 0x3bfbfbb and 0x3bfc063 compare
  before the stores at 0x3bfbfbe and 0x3bfc066. These overwrite even
  equal values. Only a difference reaches 0x3bfc06b. A repeated key
  therefore observes the preceding write, including a zero balance.
* The state dword at 0x64f01d8 gates the call through 0x64df9f0 to
  0x5c87d50. Nonzero enters it with the cell at 0x64f01c0, flag 1,
  closure table 0x63fe250 and once.rs location 219:20. The static
  initializer resolves to 0x1568de0. Vtable size and alignment are
  both eight, with two shim pointers resolving to 0x1568980 and
  0x155fd80. This agrees with the [shared LazyLock study](../RE-005-node115-lu-lazylock-value/README.md).
  The writer never reads its payload. Our inert initializer models
  the width and force operation only. Its effects and the actual
  payload are outside this comparison.
* The ring bounds failure uses the 20-byte message at 0x7c624d and
  Location 0x647dc88 for base/src/l1_map/entry.rs at 64:17.
  The local message agrees. The local panic location differs.

## Implementation and limits

The token indices and amounts are modelled as usize and u64. The user
map and blacklist represent neighbouring storage based on the genesis
study. Their exact source types remain inferred. Four new tests cover
layout, empty input, equal and changed overwrites, extremes, promotion
on a miss at 64, outer and inner trees, and preservation of neighbours.
A test-only counter measures force attempts. Three map tests also run.

Keeping only the forced inline on into_mut of the two attributes removed
by replay gave 542 bytes with separate panic paths. Ordinary method calls
allow one shared tail. The full Rust symbol has 465/517 raw-equal bytes.
All 461 bytes outside 14 four-byte operands agree. The comparator checks
ELF type, symbol role, offset and addend and places PC32, PLT32 and
GOTPCREL as S+A-P using the listed target addresses. Two guard references
have addend +20 and the rest have -4. All placed bytes agree. The CIE and
FDE program agree after excluding the FDE's CIE pointer and initial PC.
There is no LSDA. The checker rejects one mutation at every byte and
a shifted state address. Only this FDE matches among all 517-byte
indexed text ranges under this mask.

The same build's ring insertion matches 249/271 raw with six placements
and matching unwind instructions. It already belongs to foundation,
so receives no window here. Four direct dependencies differ in the library build.

| Address | Role | Rust / node bytes | Result |
| --- | --- | ---: | --- |
| 0x3cccb60 | outer entry | 778 / 756 | differing extent |
| 0x3f18ca0 | default insertion | 430 / 424 | differing extent |
| 0x3cd0da0 | inner entry | 995 / 995 | 43 differing bytes outside relocations |
| 0x370f210 | tree insertion | 213 / 263 | differing extent |

## Allocator comparison

A second pair of builds uses the same writer and a temporary map,
with tikv-jemallocator from the existing locked wire-asset harness.
Cargo runs offline. The inert main retains a function pointer.
A private map-module function performs the outer entry and default
lookup. Both methods are marked inline(never). Moving that lookup
into the map module lets LLVM omit a three-byte return-pointer copy.
With the original call site the outer entry was 759 bytes. The
build uses ThinLTO, inline threshold 275 and saved objects. The
[secondary checker](thin.py) follows the new writer's own symbols
to the emitted callees. [thin.json](thin.json) preserves the bodies,
fields, placements and differences. These are build parameters for
this experiment. The target's full flags remain unknown.

* The writer is identical to the unplaced library body and again
  matches after all 14 placements.
* The outer entry at 0x3cccb60 gives 719/756 raw and all ten
  placements agree, with matching CFI and 40 LSDA bytes.
  As in the [layout sweep](../RE-008-node115-l1map-entry-layouts/README.md),
  this constrains a value with drop and stride 88. The loop supplies
  independent evidence for the inner map at +32.
* The inner entry at 0x3cd0da0 now gives 965/995 raw and all eight
  placements agree, including the call through 0x64df4a0 to
  0x635de30 and both unwind edges to the _Unwind_Resume PLT stub.
  The CFI program and 36 LSDA bytes match.
* The tree insertion at 0x370f210 gives 239/263 raw with all six
  operands placed. Its CFI agrees. The CAPACITY assertion and
  btree/node.rs location 670:9 are checked.
* The ring insertion changes to 270/271 in length. The default path
  measures 430/424. No single build closes all
  five callees. The alternative build and foundation helpers earn
  no further registration.

Nested allocator, panic and once bindings, data and shim identity,
caller completeness and whole-ELF identity remain open. Next isolate
the outer default path's six-byte excess against the 88-byte value
case in RE-001-i3906-foundation-l1map-entry-wave1.
