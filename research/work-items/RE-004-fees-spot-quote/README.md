# RE-004 #3913 · Spot quote at 0x3c16680

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base e63905d80d with the accompanying registration, tuple and
[perpetual quote](../RE-004-fees-perp-quote/) packets. Static analysis only.
Addresses are ELF VAs. Can the same tracker, user, builder and result types
also express both branches of the spot quote?

## Evidence

Change types: non-ui

Proof of change: [Independent Rust](spot.rs), [object sections](bodies.bin),
[complete target bytes, call sites, data references, RELA fields, FDEs and
exception tables](census.json). [Two-build comparison](offline.log).

Test results: The quote differs in extent by two bytes. Four supporting
functions agree after binding 21 fields. The tests replay [1,536 static
fixtures](fixtures.tsv) with two volume representations. No additional
helper or twin credit and no gate change.

Runtime logs: [Instruction coverage and eight negative controls](fixtures.log),
[nine Rust tests and three source mutations](tests.log), [alternative
linked build](allocator.log). Only the independent tests run natively.

### Observations

FDE 0x1243470 spans [0x3c16680,0x3c17390). Scanning .text for E8 and
decoding the enclosing FDEs finds 0x3c00a4c and 0x3c11fcb. The first
caller writes 0x200 at request +0x18, clears the pointer at +0x28 and
sets +0x44. The second assembles the two bytes separately at
0x3c11fb3/0x3c11fb7. The result is written through RDI. Its fields
include two optional records, three unsigned words at +0x60 through
+0x70 and a signed pair at +0x78/+0x80. No RAX result is assumed.

The lookup at 0x3c1674c takes tracker +0xb0 and a 20-byte address. The
active pair is user +0x18/+0x20 or tracker +0x78/+0x80. The two reserved
addresses select zero. The dword at user +0x70 enables a previous pair
at +0x60/+0x68. Byte +0x44 of the request selects the first lane when
set. Byte +0x19 chooses the transformation.

| Value | First leg | Second leg |
| --- | --- | --- |
| 0 | 0 | selected rate |
| 1 | 0 | selected rate divided by 5.0 at 0x4593d0 |
| 2 | r times m | r times max(m, 1) |

In the last row, r is the rate floored at zero then multiplied by
request +0x10. The optional multiplier m defaults to zero. A negative
leg bypasses the discount. The three calls through 0x64e6da8 apply
to distinct paths. At 0x3c16ef3 the byte at request +0x18 controls
whether to keep the previous pair or calculate the active pair too.
When clear, the previous pair wins if present. The split at 0x3c16ad9
uses the original signed fee and clears both optional outputs even if
a builder was supplied. When set, 0x3c16a84 subtracts the active total
from the previous total before flooring and scaling. The builder and
referral paths use the same slots as the perpetual quote. The final
split at 0x3c17112 uses the residual after rewards. Both subtractions
have overflow report paths. High-bit inputs branch to 0x3c16f74.

### Inferences and controls

The labels settle, pricing, cross and trial describe these effects.
They do not establish the upstream Rust names or all business preconditions.
[fixtures.py](fixtures.py) uses the netting generator and the repository
instruction interpreter. It checks dynamic slots and follows both
discount routines, the referral routine and ring iterator. The keyed
lookup and returning overflow report are boundaries. Input builders
use an empty vector and the second test address as owner. The static
paths cover 634/727 quote instructions, 518 builder outputs, 150 referral
outputs, 191 rebates and 60 positive trial amounts. Each row contains
the first 17 netting inputs followed by settle, pricing, scale, multiplier
presence, builder rate (-1 absent), debit, rebate, trial, left, right,
referral presence, reward and builder payment (-1 absent). The verifier
also checks recipient bytes and the empty vector length.

The eight in-memory edits alter the active and previous offsets, multiplier
floor, rate floor, divide by five, trial subtraction, split division and
builder divisor operation. Each changes a returned field. [checks.rs](checks.rs)
repeats the cases with a deque and a tree. Only the deque was interpreted.
A separate Rust case exercises owned share copying, the previous-rate branch
and rejection above i64::MAX. Changing the fifth, settlement or cross branch
fails the fixture test.

### Comparison and limits

| VA | Rust / target bytes | Result |
| --- | ---: | --- |
| 0x3c16680 | 3346 / 3344 | unmatched, 71 object fields |
| 0x3c17390 | 512 / 512 | 497 raw, 4 bindings |
| 0x3c154d0 | 818 / 818 | 769 raw, 13 bindings |
| 0x3c15810 | 903 / 899 | unmatched |
| 0x4561f70 | 102 / 102 | raw equal |
| 0x4716f00 | 746 / 211 | unmatched |
| 0x37c6220 | 552 / 552 | 536 raw, 4 bindings |

The shared comparator follows two E9 forwarders. Equal extents require
exact bytes after PC32, PLT32 and GOTPCREL placement with addend -4,
CIE and FDE checks and rejection of a bit flip at every byte. The tree
iterator now agrees in this build. Its two navigate.rs Locations
(534:47 and 161:36) agree including the path behind the object R_X86_64_64
and target RELATIVE pointers. Slot 0x64df830 points at 0x1680c10. The
iterator already has a rust-alloc comparison. These results constrain
destinations without establishing linked placement or callee closure.

There is no aligned comparison of unequal extents. The quote reserves
0x118 stack bytes versus 0x128, has a 36-byte exception table versus 46,
and calls an extra allocator shim. The locked jemalloc ThinLTO build
gives 3,350 bytes (0xd16). No direct vtable dispatch was identified.
Allocation, panic, diagnostic and unwind closure, nonempty share handling
in the target, actual map lookup and full component ownership remain open.
Next isolate which by-value request fields survive the inlined state lookup
and recover the missing four-byte difference in the referral routine.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools and rustc 1.95.0. Use fresh work/referrer-build and work/spot-quote
directories. The build joins the independent spot method to the perpetual
tracker in a temporary crate and uses the same locked IndexMap 2.10.0,
three codegen units, optimization level 3 and overflow checks.

```sh
q=research/work-items/RE-004-fees-spot-quote
bash research/work-items/RE-004-fees-register-referrer/build.sh
bash "$q/build.sh"
python3 "$q/census.py" | diff -u "$q/offline.log" -
python3 "$q/fixtures.py" | diff -u "$q/fixtures.log" -
bash "$q/test.sh" | diff -u "$q/tests.log" -
bash "$q/allocator.sh" | diff -u "$q/allocator.log" -
(cd "$q" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c009ff --stop-address=0x3c00a51 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c11f6f --stop-address=0x3c11fd0 artifacts/node/115/hl-node
```

Both Python commands accept --write to regenerate their extracts.
