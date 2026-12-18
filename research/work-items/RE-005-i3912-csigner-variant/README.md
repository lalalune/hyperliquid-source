# RE-005 #3912 · Tagged MessagePack struct variant at 0x471cf80

Component action-wire, dependency vendored-crates. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2de79fe31a. Which variant writer does the named CSigner arm
use, and how does it size the buffered field array? One complete
dependency FDE. No first-party, twin or gate credit.

## Observations

All addresses are ELF VAs. Inside 0x36b1600 the call at 0x36b26b7
passes Action, CSigner, type and CSignerAction to 0x46da980. That
1,186-byte writer passes voteJail, length 8 and count 2 to the call
at 0x46daa0b. census.json keeps both caller blocks and the compiled
caller's corresponding voteJail site.

FDE 0x12c1a4c covers [0x471cf80, 0x471d1fa). Offsets from its start:

* +45 sets 2 for the map length writer at +50. Its failure branches
  to +170. +89 through +101 fetch two string pairs from the tagged
  serializer, passed to 0x41b1ac0 at +113. Failure goes to +195.
* +137 compares the map's first word with 0x8000000000000000.
  Equality sends the inner name to 0x41c6110 at +154. Otherwise the
  name goes to 0x41c6610 at +243. Both compare the result against
  2. The latter success increments a u32 at stack +32, with -1
  branching to +529 and a checked-add panic at +536. The location
  on each side is rmp-serde src/encode.rs line 525 column 17.
  The full path hashes differ.
* +273 loads the field count. +335 through +345 multiply by 80,
  and +346 through +360 bound the count by floor((2^63-1)/80).
  An excessive count reaches +361 with zero alignment. Zero size
  uses the nonallocating path at +454 with pointer 8. A nonzero
  size calls through 0x64df480 at +431. Null returns to the same
  error handler with alignment 8. The result stores capacity, pointer
  and zero length at +488 through +495, and the name pair at +503
  and +507.

The adjacent 0x46da060 arm instead calls 0x471d460 at 0x46da0eb.
Its two string calls both resolve to 0x41c6610. This distinction
agrees with RE-005-i3912-spot-deploy-pair. No reuse across the two
writers. No vtable dispatch identified here.

## Implementation and comparison

driver.rs instantiates rmp_serde::to_vec_named on a tagged subset.
The CSigner model uses the separate csigner-time finding. Retain and
a reserve function pointer preserve general helper arguments in this
experiment. They imply no additional Action tag. The two-entry map
and 80-byte elements agree with serde buffering named fields as
(&str, Content). The original type names and build settings are
inferences. build.sh applies inline attributes to four methods in an
isolated serde 1.0.229 copy and uses ? for nested Content boxing.
This changes code generation in the harness. The vendored source
tree remains untouched.

Two independent Linux builds with rustc 1.95.0, ThinLTO, opt-level
3, overflow checks and two driver codegen units give identical
object bodies and records. 578/634 bytes agree raw. Both the object
and linked code agree on all 578 bytes outside fourteen four-byte
PC32, PLT32 and GOTPCREL operands with addend -4. Eight units give
607 bytes. The verifier rejects truncation and extension and flips
one bit per byte. Each masked mutation changes the resolved target.
CIE and FDE agree excluding the personality displacement, CIE
distance, initial PC and LSDA displacement. All 31 LSDA bytes match.
The indirect personality bodies have equal length, with identity
open. All three unwind calls resolve through named PLT slots.

## Remaining gaps

Target versus compiled sizes are 713/672 for map length, 219/222
for serialize_entry, 1270/1271 and 532/523 for the string writers,
194/178 for allocation and 165/152 for deallocation. Allocation
error and checked-add panic agree outside their own relocations.
Nested calls, allocator internals, helper unwind and placement are
open. The CSigner caller is 1,052 bytes in this build. Next isolate
its repeated 64-byte Content moves and the field vector grow calls.
No runtime or whole-program claim.

## Reproduce

From the repository root with cached locked dependencies, pyelftools
and GNU binutils. Use fresh directories. The static reader is reused
from RE-005-i3912-tagged-order-arms with comparison code adapted from
RE-005-i3912-csigner-time. Neither the node nor the probes run.

```sh
d=research/work-items/RE-005-i3912-csigner-variant
bash "$d/build.sh" work/lane27/va
bash "$d/build.sh" work/lane27/vb
python3 -B "$d/census.py" --builds work/lane27/va work/lane27/vb
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add --write to the two-build command to regenerate census.json and
bodies.bin. Initial registration uses `python3 -B "$d/register.py"`
and `make catalogue`. The existing component shard also holds the
corresponding unit variant and end helpers.
