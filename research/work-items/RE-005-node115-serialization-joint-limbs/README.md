# RE-005 #3929 · One four-word reader for both QC and proof rows

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 385e3aa69b. Static Rust comparison only. No gate or
registry change. The question is whether each map's previously matched
caller can retain a matched group reader and scalar in the same build.

## Evidence

The [sort comparison](../RE-005-node115-serialization-qc-sort-chain/)
stopped at a 338-byte [u64; 4] decoder. The
[upper experiment](../RE-005-node115-serialization-greeting-row-chain/)
recovered the 479-byte decoder separately, with a 486-byte caller
instead of 482. Here each map builds with its own row, the 479-byte
decoder and all four calls to its scalar. Each arrow below follows
the new object's symbol and checks the signed displacement in #115.
Addresses are ELF virtual addresses, ends exclusive. Offsets mark the
four-byte operand in decimal.

| Complete FDE | Outgoing fields in focus |
| --- | --- |
| 0x4de6470..0x4de6635 | +16 row 0x5820e50, +26 vector 0x5825e60 |
| 0x5820e50..0x582101f | +173 signature 0x542efe0 |
| 0x542efe0..0x542f1c2 | +25 and +93 both 0x5821540 |
| 0x4de6040..0x4de6205 | +16 row 0x542bfd0, +26 vector 0x5826110 |
| 0x542bfd0..0x542c28e | +25 key 0x581fec0, +86 and +212 both 0x5821540 |
| 0x5821540..0x582171f | +95, +162, +229 and +292 all 0x5821250 |
| 0x5821250..0x5821335 | +89 table 0x935bdc, +172 via 0x64e6c38 to 0x58225c0, +196/+220 via 0x64e7f78 to 0x5822700 |
| 0x58225c0..0x58226fc | +89 table 0x935c24, +283/+307 via 0x64e7f78 to 0x5822700 |

Both vectors use +35 for the same u64 symbol reached by the four
calls. They take the row callback indirectly. In each compilation the
vector +617 and group +469 also point at one shared Location symbol.
The checked subtraction in [words.rs](words.rs) gives fork/de.rs
225,13. Target 0x64b0ff0 points at z_forks/bincode-fork/src/de/decoder.rs
93,13. Group +456 reaches 0x64b0f08, impls.rs 499,20 in the same
target directory, versus fork/de.rs 246,40. The two panic slots
are 0x64df830 and 0x64df848. Sharing is recovered, path and line
identity remains open.

## Implementation and controls

[Joint replay](joint.py) reuses the generic vector and two map harnesses
from [vector unwind](../RE-005-node115-serialization-vector-unwind/).
It compiles the MIT bincode 2.0.1 collector in the same Rust module as
the array decoder, taking the implementation starting at the first
core::mem import from src/de/impl_core.rs in the cached crate
36eaf5d7b090263e8150820482d5d93cd964a81e4019913c972f4edcc6edb740.
Only the temporary library drops its crate-wide unsafe prohibition
for upstream MaybeUninit code. No compiler-internal attributes.

The inferred reader claims 32 bytes before iteration. Each of four
reads refunds eight under a limit and then calls the checked scalar.
The first refund uses pattern matching immediately after the claim.
Later refunds call the same method as the vectors after prior mutable
reads. This is a source hypothesis. At +20 the target tests a 32-bit
tag against one (83 3e 01 75 2f). Replacing only the first pattern
with is_some() yields 80 3e 00 74 2f, still 479 bytes, differing at
+20, +22 and +23. Moving only the collector to a child module leaves
144 bytes. Both failed compiler objects are retained as function
bytes and RELAs under negatives. The test rejects every one-byte
target mutation, truncation and frame edit in the focused callers,
group and scalar, plus substitutions of 0x2cd7d90 and 0x2cd7ac0 at
the group and scalar calls respectively.

[records.json](records.json) contains complete unplaced object bodies
keyed by hash, FDE and target hashes, source symbols and actual fields
per build. Each comparison checks the indexed FDE against its decoded
range and checks every byte outside PC32, PLT32 and GOTPCREL RELAs.
Each masked field must be zero before placement and reach the recorded
destination in the target. The verifier follows the object graph from
each map including both sort paths. It checks prior body hashes and
field layouts, RELATIVE slots, jump tables and literals. The two maps
are separate builds. Within a build all repeated destinations must
agree on code and linked frame program.

| Build | FDEs | Raw equal bytes | Equal outside RELAs | Fields | Full frames |
| --- | ---: | ---: | ---: | ---: | ---: |
| Votes | 26 | 19,787/20,456 | 19,728/19,728 | 182 | 25 |
| Proofs | 29 | 22,816/23,566 | 22,754/22,754 | 203 | 28 |
| Distinct target addresses | 41 | 33,410/34,533 | 33,321/33,321 | 303 | 39 |

Three FDEs match raw, 38 only outside RELAs and zero fail this
text comparison. Fourteen addresses overlap the builds. The 41
addresses have 27 distinct unplaced body hashes. No additional
coverage is claimed for shared code or helpers owned elsewhere.

## Reproduce

Run at the repository root on Linux x86-64 with Python 3.12,
Capstone 5, rustc +1.95.0 (59807616e, LLVM 22.1.2), edition 2021,
opt-level 3, overflow checks, v0 symbols and ThinLTO. Vote support
uses four codegen units. Proof support and trees use three and six.
Both applications use sixteen. The allocator uses the existing
peer-entry frozen offline Cargo lock and four jobs. Transient objects
go under work/. No captured code or compiled probe executes.
Initial capture added --write. The replay rebuilds twice and checks
[offline.log](offline.log) and the full record.

~~~sh
p=research/work-items/RE-005-node115-serialization-joint-limbs
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/joint.py" >work/joint-limbs.log
cmp "$p/offline.log" work/joint-limbs.log
python3 -m pytest -q tests/test_serialization_{vote_triples,qc_outlined_votes,paired_maps,greeting_signature}_115.py
~~~

## Remaining gaps

Both 687-byte vectors have matching CFA instructions but retain
the five extra LSDA bytes documented in vector unwind. Other frames
use its object-end padding and CIE personality relocation rules.
External imports, allocator and panic destinations, the unwind
runtime, original source types, possible vtables outside this trace
and independent final placement remain open. Next determine whether
stable Rust can preserve the indirect cold calls and remove the extra
exception-table entry together.
