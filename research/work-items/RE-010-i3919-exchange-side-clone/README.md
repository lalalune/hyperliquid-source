# RE-010 #3919 | Which parts of each participant are deep copies?

Exchange orchestration, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Based on ba7c4626f772dc9b39425fe6d1e895ba48f912c1 and the adjacent
[flush cleanup](../RE-010-i3919-exchange-flush-cleanup/README.md) packet.
ELF VAs with exclusive ends. Independent MIT probe, static only. No new
window or gate claim.

## Observations

| Route | Flusher and two E8 sites | Clone FDE | Pair drop site and destination |
| --- | --- | --- | --- |
| Spot | 0x241a3c0 at 0x241aa4a and 0x241aaba | 0x296cfa0..0x296d3be | 0x241af91 to 0x2429a70 |
| Perpetual | 0x2419810 at 0x2419d32 and 0x2419db2 | 0x296d3c0..0x296d7be | 0x241a209 to 0x2428f90 |

Both clones save RDI as the output base. At +0x14 they load the old
pointer through RSI. At +0x17 and +0x1e they advance and publish the
cursor before any allocation. The increments are 296 and 288 bytes.
Spot tests the first dword for 1 before copying bytes 8..24. Perpetual
copies the first 16 bytes directly. Subsequent offsets below are for
spot. Subtract eight for perpetual.

* A byte at +276 controls a 16-byte payload at +277. A 20-byte field
  at +256 is copied independently.
* The first optional buffer starts at +192. The sign-bit-only capacity
  skips it. For a present buffer, length +208 supplies both the new
  capacity and the new length. Zero length gives pointer 8. Otherwise
  the allocation and memcpy at 0x296d08a and 0x296d0a7 take length
  times 32, with the source pointer from +200. A word and 20 bytes at
  +216 and +224 accompany this buffer.
* Qword +56 equal to 2 skips a 136-byte region. For the two remaining
  cases only the low dword equal to 1 enables the word at +64 and
  20 bytes at +72. Both cases still test capacity +96. The same buffer
  rules use pointer +104, length +112 and fields +120 and +128.
  Spot calls at 0x296d1a1 and 0x296d1c0. Perpetual uses 0x296d493,
  0x296d4b0, 0x296d5a7 and 0x296d5c6 for its two allocation/copy pairs.

The two allocation-error calls have different exception coverage. Only
the second is covered by the cleanup entry. In spot, the interval is
[989,1003) with landing pad +1005. In perpetual it is [957,971) with
pad +973. Each pad doubles the saved outer capacity for a zero test,
skipping release for zero and the sentinel. Otherwise it calls sized
free with flags zero before resuming the exception. The compiler also
covers just the second error call, with different PCs. The complete
target and object tables are in records.json. No linked CFI equality
is claimed for either clone.

## The pair discriminant separates two prefix models

In each caller, four copies of one stride follow each clone. Copy four
and copy eight write adjacent stack slots. The next copy excludes just
the first word. Each caller compares that saved word with 2.

| Route | RSP offsets | Final copy length | Compare and equal destination |
| --- | --- | ---: | --- |
| Spot | 0x260 and 0x388 | 584 | 0x241ab1f to 0x241ac9a |
| Perpetual | 0xf0 and 0x210 | 568 | 0x2419e2f to 0x2419fb5 |

The probe compiles None for an optional pair. A spot prefix of
Option<[u64; 2]> and a perpetual prefix of (Kind, u64) both produce
a qword store of 2 at offset zero. Kind has two cases and repr(u64).
Replacing it with u64 gives identical perpetual clone bytes and all
eight object operands, but the absent pair now stores 3 at +48.
Thus two unrestricted words fail this optional-pair interpretation
despite the identical clone. The test supports a two-state leading
field, without identifying its nominal type. The branch implications are
checked below.

## Implementation and comparison

The Rust model uses an optional Layer with its own optional header and
optional vector. This accounts for tag 0 retaining a buffer, unlike tag 2.
Rows are opaque 32-byte values. Vector validity supplies the length bound
used by the probe. ManuallyDrop permits outer-first cleanup independent
of physical order. The field names, nominal types and valid domain beyond
these layout constraints remain inferences.

| Function | Object bytes | Target bytes | Normal return paths | With 0 / 1 / 2 allocations |
| --- | ---: | ---: | ---: | ---: |
| 0x296cfa0 | 990 | 1054 | 84 | 40 / 36 / 8 |
| 0x296d3c0 | 934 | 1022 | 42 | 20 / 18 / 4 |

Both clones remain unmatched. Two clean builds agree. The checker
disassembles complete bodies with Capstone and follows static definitions
from +0x21 through every acyclic path ending at RET. It labels moves
by input byte, literal, shifted length or allocation site, including
stack spills. It compares branch opcodes and directions, both operand
definitions of every test, allocator and memcpy argument definitions,
and the definitions reaching every active output byte. All agree in
the two path sets. The count factors are two suffix states, three
outer states and seven layer states, plus two prefix states in spot.

Each comparison retains all discriminators. The only differing output
labels over these paths fall within the words at +64, +120, +184 and
+208 when their payloads are absent. Padding, inactive payloads and
unspecified incoming register contents are outside the value claim.
Path counts describe static branch alternatives. They make no claim
about runtime reachability or frequencies. The pass assumes the observed
register convention and normal allocator and memcpy contracts. It does
not run the code.

A separate comparison covers all paths to the two allocation-error calls.
For each it checks the failed allocator result, alignment 8 and the same
scaled size as the attempted allocation. At the second error, LSDA binds
the landing pad. The target retains the outer capacity at RSP+0 and its
pointer at RSP+40. The probe instead uses R15 and RSP+32 (spot) or RSP+24
(perpetual). The pad checks follow the size and pointer definitions back
to the first allocation when present. They also check the double-capacity
test, zero flags and forwarding of the saved exception pointer to resume.

| Route | First allocation failed | Second failed with absent / empty / allocated outer |
| --- | ---: | ---: |
| Spot | 4 | 8 / 8 / 8 |
| Perpetual | 2 | 4 / 4 / 4 |

These are static paths to error handlers. They do not establish that
the handlers unwind. Only the allocated outer case would free memory
on unwind. Three more controls independently change the error alignment,
cleanup shift and saved pointer displacement.

The source-pair controls at 0x2429a70..0x2429b29 and
0x2428f90..0x2429049 each match 169/185 raw and 169/169 outside four
GOTPCREL fields at +39, +85, +121 and +173. Each places 185/185 using
S-P-4 with slot 0x64df4a0. Both 24-byte CIEs and 52-byte FDEs agree,
without LSDA. The patterns have 16 and 14 equal-size FDE candidates
respectively. Only the two actual caller bindings are interpreted.
Both already have coverage. Slice cleanup in this build is 153 versus
110 at 0x2301ab0 and 0x22ff600. The earlier separate signed-capacity
model still reproduces those two sites.

The checker tests a wrong stride, moved allocator slot, 16-byte scaling,
omitted path and altered active output origin per clone. Each pair
control also rejects all single low-bit byte changes, short and long
extents, changed symbols and changed addends. The archive preserves
all raw bodies including misses. No masking or aligned-byte credit is
used for unequal lengths.

## From two completed clones to the borrowed update

The zero-price jump and the pair test reach the same query. The first
branch precedes cloning. On normal return the second branch cannot take
the equality edge in spot. Every spot output has first word zero or one.
In perpetual, the word comes directly from input bytes 0..8. The same
conclusion holds for a valid Kind in the probe. An arbitrary first word
of 2 would take the edge in the target. The check does not establish
that such an input is valid. Neither route tests participant two here.

| Route | Price test and zero edge | Compare and equal edge | Update call, GOT and target | Common query call, GOT and target |
| --- | --- | --- | --- | --- |
| Spot | 0x241a9d3, 0x241a9e6 | 0x241ab1f, 0x241ab28 | 0x241abca, 0x64e5b60, 0x3c10000 | 0x241acaf, 0x64e5b68, 0x3c118e0 |
| Perpetual | 0x2419cbd, 0x2419cc5 | 0x2419e2f, 0x2419e3b | 0x2419ee5, 0x64e5b40, 0x44896f0 | 0x2419fc8, 0x64e5b48, 0x448a370 |

handoff.py follows straight-line definitions from the price load on the
two fall-through edges. It starts with the copied record at RSP+0xb78
or RSP+0x918. The spot output register R13 is based on the loop entry
and back edge at 0x241a48f and 0x241aea5. Perpetual RBX comes from
0x2419c39. These are local live-in assumptions. The checker pins those
LEAs without proving all reaching definitions. It follows both cursor
words, checks the two clone inputs advance exactly to the end and
distinguishes their output labels from the original pair. It invalidates
caller-saved registers across each call. Each route makes eight
single-participant copies, then saves and restores the pair minus its
first word via two copies. The update takes RSI pointing at the restored
pair. Its suffix exchanges the first two qwords, then preserves the
remaining 37 bytes. The query uses the original first suffix word in RSI.

The two additional Rust functions change_a and change_b compile to
100 bytes each. Their sole relocation is GOTPCREL memcpy at +50 with
addend -4. The checker decodes every instruction, including PSHUFD
0x4e which swaps the two qwords, and compares the resulting byte origins.

| Argument | Pair | Suffix | Total compared | Trailing padding |
| --- | ---: | ---: | ---: | ---: |
| Spot | 592 | 53 | 645 | 3 |
| Perpetual | 576 | 53 | 629 | 3 |

All origins agree. This measures a transfer, including copies of
potentially uninitialized bytes within the pair. Only active clone
fields have value claims. No standalone target function is inferred
for these sequences. Names price and index follow the earlier
[spot consumer](../RE-010-node115-exchange-spot-consumer/README.md)
and [perpetual fills](../RE-010-i3929-perp-fills/README.md) analyses.
The comparison does not rely on those meanings.

On return, 0x241abd0..0x241ac9a and 0x2419eeb..0x2419fb5 have the
same ordered capacity guards, pointer loads, length scaling and free
slot as the placed pair destructors. The checker binds each bypass
to the end of its own call. Spot reads capacities at 192, 96, 488,
392 relative to the argument. Perpetual reads 184, 88, 472, 376.
In each pair the second and fourth tests additionally skip on tag 2
at capacity minus 40. The inline form uses stack displacements and
reloads the sentinel. The standalone form retains it in R14 and
ends with a tail jump on the final free. The shared query follows
normal cleanup. This supports a borrowed update argument. The checker
does not assume the update leaves every field unchanged or establish
its exceptional behavior.

Five additional controls per caller alter the restoring memcpy source,
the tested discriminant, the compiled shuffle, the first overflow bypass
and the final free slot separately. All are rejected. records.json
retains the compared instruction ranges, FDEs for the four destinations,
call bindings and transfer edges. This adds no count for the two queries
already registered in other components.

## Which pair remains owned when a call unwinds?

The caller LSDA separates the update from both later calls. The checker
requires coverage of the entire six-byte indirect call with action 0.
It decodes both landing paths through the source pair call and checks
the direct destinations against the two placed Rust pair drops.

| Route | Update interval and pad | Copied pair call | Query and next call interval and pad | Original pair call |
| --- | --- | --- | --- | --- |
| Spot | [0x241abb5,0x241abd0) to 0x241af3f | 0x241af52 | [0x241aca2,0x241acd5) to 0x241af7e | 0x241af91 |
| Perpetual | [0x2419ed1,0x2419eeb) to 0x241a1c0 | 0x241a1d0 | [0x2419fbd,0x2419fe4) to 0x241a1f9 | 0x241a209 |

If the update unwinds, the first drop uses the exact RSI buffer
previously passed to that update. The path then jumps to 0x241af89 or
0x241a201, taking RDI from the original record at RSP+0xb78 or RSP+0x918.
Unwinding either subsequent call goes directly to the original pair
cleanup after saving the exception and iterator cursor. The copy was
already released or skipped on the normal path into the query.

On query return, the spot path saves RAX and RDX to RSP+0x50 and +0x48,
then passes the original record in RDX at 0x241accf via 0x64e5b70 to
0x3c0dea0. Perpetual saves the results in R12 and R14 and uses RBX as
RDX at 0x2419fde via 0x64e5b50 to 0x4487910. The RBX live-in and
callee-save assumptions above apply. These observations support continued
caller ownership of the source. They do not establish which fields the
callees mutate. Redirecting the update pad, changing the jump to the
common cleanup, moving the source pointer or changing the final GOT
operand each fails the comparison.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0 (59807616e, LLVM 22.1.2).
The imported build reader runs cargo +1.95.0 rustc -j 4 --quiet
--release --offline --locked -p exch --lib with -Csave-temps, ThinLTO,
two CGUs, overflow checks, opt-level 3 and
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all".
The allocator stand-in leaves external calls unresolved.

    p=research/work-items/RE-010-i3919-exchange-side-clone
    python3 "$p/verify.py" >work/side-clone.log
    cmp "$p/offline.log" work/side-clone.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x296cfa0 --stop-address=0x296d7be artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x2419810 --stop-address=0x241b097 artifacts/node/115/hl-node

No whole-link, allocator implementation, vtable or full component
identity result. Next resolve the outer length and adjacent word load
at 0x296d04c, which the probe splits, and the differing slice cleanup.
