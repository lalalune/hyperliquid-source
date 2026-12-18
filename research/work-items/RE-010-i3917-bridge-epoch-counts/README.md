# RE-010 #3917 · Which validator-set records count toward the bridge limit?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Bridge, ELF virtual addresses, source reference bc3e54805f. Static only.
The two counters remain extent mismatches. No new registry or gate credit.

## Observations

The [earlier comparison](../RE-008-staking-pending-count-4353610/)
separated the jail tracker and measured a 876-byte profile probe. Here
the [linked decision build](../RE-010-i3917-bridge-linked-decisions/)
supplies both actual caller specializations. The two counter FDEs differ
only inside their nine references. Count one instruction layout. The
ring and tree destinations distinguish the two uses.

| Caller | Call site | Counter FDE, half open | Probe | Ring | Tree |
|---|---|---|---|---|---|
| 0x368b9d0 | 0x368c01e | 0x4352850..0x4352bc9 | 0x86950 | 0x4552770 | 0x35bd570 |
| 0x368e2e0 | 0x368e91f | 0x4353290..0x4353609 | 0x87140 | 0x45521d0 | 0x35bd940 |

The probe calls at the same offsets. Both post-call guards reproduce
CMP RAX,2199 and the complete unsigned JA. In each counter the outer
step reaches 0x37ca060 and both inner step calls reach 0x37c7030.
The two caller paths share these node iterators but use distinct compiler
adapters. Each adapter jumps to a B-tree step with a shorter body
(500 vs 532 bytes outer, 513 vs 545 inner). The mappings do not prove
step identity.

At counter +0xf3 the byte at record+32 selects the path. A zero byte
selects record+33 as the optional reference, taking the non-null branch
at +0x1e2. That path consumes the inner iterator without searching either
voter map. It contributes zero even if a row is present. The other path
enters at +0x1e4 and tests membership. Ring search returns zero on a hit.
The tree path inverts the low result tag. Both feed the checked increment.
The outer accumulation at +0x62 selects all ones on carry.

The model interprets zero as Done for a unit payload. An open record
counts only for a voter in its first map. The ring rows for unit votes
and signatures have strides 32 and 104. See the [filter](../RE-010-i3917-bridge-outstanding-counts/tally.rs)
and [boundary tests](epoch_tests.rs). The tests cover all eight storage
combinations, missing signers, a completed row among 0, 2198, 2199 or
2200 open rows, and outer overflow. These are tests of the authored model.

## Implementation and comparison

[Raw results](comparison.json) include the four complete counter byte
strings, all call and data fields, unwind records, paired instruction
ordinals and four unmodified compiler search bodies. [epoch.py](epoch.py)
uses the two caller offsets to find the linked SatSum symbols. Each is
880 bytes and 222 instructions against 889 bytes and 224 instructions.
No truncation, instruction alignment credit or operand placement.

[paths.py](paths.py) follows both successors of each conditional branch
from entry, pairing 201 instruction states for each counter. It compares
decoded operations and operands, follows jumps, skips NOPs, reverses
successor order for inverse conditions and uses the checked reference
ordinal for calls and RIP operands. One-based ordinals are relative to
each disassembled body. The only unvisited instructions are the six
node and seven probe padding NOPs listed in the results.

* The total lives in R13 in the node and RBX in the probe between
  iterations. The first uses R13 for the sum and the second uses RAX.
  Both six-instruction sequences load the total at RSP+72, add RBX,
  and select the unsigned maximum on carry. The checker requires the
  specific operand sequences and rejects branches into either sequence.
* The store of the previous total at RSP+72 moves from node instruction
  64 to probe instruction 115. Both occur before the inner loop. The
  adjacent iterator slots are RSP+0 through +71 and RSP+80 through +151.
  The path comparison checks the spill separately. It assumes ordinary
  valid iterator storage and the System V callee-saved register convention.
* On the completed path, node instruction 24 zeroes EBX and falls through
  to the add. Probe instruction 194 zeroes EBX and then checks R14 < RBX
  unsigned at 195–196. This branch cannot fire with zero RBX. Only that
  edge is excluded. On the open path both overflow branches are compared.

All nine fields per probe come from .rela.text. The two panic Locations
agree in path, line and column for accum.rs:204:1 and filter.rs:243:17.
The GOT slots at 0x64df520 and 0x64df848 resolve to addition and subtraction
overflow handlers at 0x1681da0 and 0x1681e40. Both counters have zR CIEs
and no LSDA. The checker verifies FDE links and extents, then compares
the CFI program except the advance at FDE +51. That advance places the
stack restoration at +0x354 vs +0x34b, nine bytes apart.

| Search FDE | Raw equal | Equal outside GOTPCREL |
|---|---:|---:|
| 0x4552770 | 439/459 | 439/439 |
| 0x35bd570 | 223/227 | 223/223 |
| 0x45521d0 | 435/455 | 435/435 |
| 0x35bd940 | 223/227 | 223/223 |

Only twelve four-byte compiler fields are excluded across these searches.
All reference memcmp via the import at 0x64dfb50. Frames agree outside
the validated four-byte CIE and PC links. These are previously measured
library helpers. The two tree bodies do not confer separate layout credit.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Two fresh builds use
the linked decision model's locked offline ThinLTO release profile,
overflow checks, 16 codegen units and --emit-relocs. The Rust test
harness links the same base rlib and Cargo dependencies separately.
Only the authored tests run.

```sh
p=research/work-items/RE-010-i3917-bridge-epoch-counts
python3 -B "$p/epoch.py" >work/check-epoch.log
cmp work/check-epoch.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Use --write to regenerate comparison.json. [Offline results](offline.log)
include both builds. Each comparison rejects ten targeted instruction
mutations per counter, a truncated probe, a missing reference, shifted
destinations and a changed CFI advance. The four searches reject every
single-byte flip, omitted field and truncation. This correspondence is
a static check under the stated assumptions. It leaves the iterator
implementations, panic and import bodies, global data, vtables, original
types and full bridge denominator open. Next isolate why the probe retains
the unsigned count check on the zero path after loop unswitching.
