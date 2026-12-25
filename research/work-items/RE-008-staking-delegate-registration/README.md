# RE-008 #3928 · TokenDelegate calls at 0x2c68d79, 0x2c68da5 and 0x2c68e40

Staking, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main 99dbb52ccc plus the [typed ledger](../RE-008-staking-delegate-ledger/).
Static comparison only. Does the self-undelegation path call a registration
lookup compatible with the same state and row that the ledger mutates?

## Evidence

All addresses are ELF VAs. At 0x2c68d53 the caller copies the final four
address bytes to the stack, then copies the first 16 at 0x2c68d5e.
RDX points at this temporary. The call at 0x2c68d79 has the operand at
0x2c68d7b, via GOT 0x64e7e78 to 0x3c3a0b0. The earlier call at 0x2c68cdc
uses the adjacent slot 0x64e7e70 to 0x3c34fd0. Each reference resolves
to its corresponding definition in one relocatable ELF object.

The registration code reads state+0x288 at 0x3c3a0cb. The ring path
calls 0x4555050 at 0x3c3a1a5. The ledger also addresses +0x288 and calls
that helper at 0x3c35587 and 0x3c357f0. On success the lookup writes 12
bytes to result+4 and sets tag 0x1a2. The caller checks the tag at
0x2c68d84 and reads the payload at 0x2c68d8b and 0x2c68d8f. A missing
row yields 0x95. The ledger can store 1 at row+24 at 0x3c3586f.

The independent Rust experiment joins the [batch 23 lookup](../RE-008-node115-staking-identity-batch-23/)
to the [batch 20 ledger](../RE-008-node115-staking-identity-batch-20/)
by replacing six opaque u32s with a Moment and three u32s. Both consumers
now use one 28-byte Runtime type in the same 784-byte Staking. The ring
stride is 48 including the address. The build checks the offsets and
the verifier compares LLVM call and definition attributes for a 112-byte
result aligned to 16, state aligned to 8 and a 20-byte address aligned to 1.
These are compatible inferred layouts. The other 12 row bytes remain opaque.

## Complete FDE comparisons

| VA range excluding end | Bytes | Raw equal | Equal outside fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x2c68bb0..0x2c68e80 | 720 | 693 | 692 | 7 |
| 0x3c34fd0..0x3c35a0e | 2622 | 2553 | 2538 | 21 |
| 0x3c3a0b0..0x3c3a285 | 469 | 459 | 457 | 3 |
| 0x4555050..0x455524d | 509 | 489 | 489 | 5 |
| 0x46f40b0..0x46f411d | 109 | 73 | 73 | 9 |
| 0x46e7e30..0x46e7e7e | 78 | 66 | 66 | 3 |
| 0x46dc4d0..0x46dc51e | 78 | 66 | 66 | 3 |
| 0x3d66200..0x3d6631e | 286 | 270 | 270 | 4 |
| 0x15ed960..0x15edb81 | 545 | 521 | 521 | 6 |
| 0x162a9a0..0x162ab02 | 354 | 306 | 306 | 12 |
| 0x16290d0..0x16292fc | 556 | 508 | 508 | 12 |
| Distinct target ranges | 6326 | 6004 | 5986 | 85 |

bodies.bin contains the unmodified compiler text in table order. Both
search instantiations resolve to one target. records.json preserves
both sections and their CFI padding separately. Each four-byte
PC32, PLT32 or GOTPCREL field is placed at its recorded destination
with addend -4 except the two selector references at +8 and +63.
Their +20 addends select the Once word at cell+24. All placed bytes
agree. The target instructions must
resolve to those destinations. Four Rust symbol hash suffixes changed
with the shared type and are checked explicitly. CIE and CFI checks
allow exactly four extra compiler CFI padding bytes on the ledger,
registration and registration's search copy. None has an LSDA.

## The next caller edge

policy.o links all.o with the exemption selector. The chain byte at
exchange+0xb9a reaches 0x46f40b0 via the 0x2c68da5 call and slot
0x64e7e80. The returned pointer goes to the 0x243c970 lookup at
0x2c68db1. selector.rs shares Chain and Address with the ledger.
The unit-valued map agrees with the
[batch 24 set selector](../RE-008-node115-staking-identity-batch-24/).
Changing the selected tag from 3 to 2 changes only selector byte +3.
The non-3 tail slot 0x64e5be8 resolves to 0x46f3fc0.

The 32-byte LazyLock at 0x64fdb90, 40-byte vtable at 0x6493680 and
two 24-byte Locations at 0x64936a8 and 0x64936e8 agree before pointer
relocation. The latter each reference the compiler's full 76-byte
once.rs path. The vtable pointers at +24 and +32 select the two
78-byte methods in table order. The two distinct destinations come
from the RELATIVE entries, with data and panic bindings from the
[guard comparison](../RE-008-staking-guard-3c377b0/). All three
extra frames have matching CFI without extra padding. The selector
initializer is a deliberate external contract. Its 6-byte thunk does
not reproduce the 277-byte FDE at 0x46e7ec0. The
[separate initializer build](../RE-001-node115-l1shared-high-tag3/)
provides no additional credit here.

## Staking deadline twin and calendar helpers

The additional clock/linked.o experiment replaces Moment with the
base crate's Chrono NaiveDateTime and borrows the 12-byte registration
result. The caller, ledger, registration and selector retain their raw
code. All four indirect calls from TokenDelegate resolve to their
respective definitions. The 0x2c68e40 call passes 31,557,600 seconds
and uses slot 0x64e7e88. The [observer source](../RE-001-node115-foundation-observer/)
compiled against the locked base crate and vendored Chrono 0.4.38
reproduces its 0x3d66200 twin. No extra window is counted for the
observer at 0x1570f30. The clock experiment compares the four clock
bodies and checks the four caller bindings. The other seven comparisons
above come from all.o and policy.o.

The three indirect calls in the twin bind compiled helpers via slots
0x64e0f70, 0x64e0f78 and 0x64e0aa0. The fourth field selects the
12-byte maximum timestamp at 0x4679d0. This is consistent with a cap at
i64::MAX nanoseconds and a maximum timestamp on calendar overflow.
The two calendar tables at 0x46bcaa and 0x46be3b agree over 401 and
400 bytes. The duration constants are checked in eight-byte slices.
The 11 panic Locations match including line, column and the path at
each relative relocation. Before applying the explicit rustc path
remap in clock.sh the 42/43-byte vendored paths differed from the
66/67-byte paths in the target. This is a build assumption inferred
from those paths. It gives no evidence of original filesystem layout.
The duration CFI matches directly. Deadline and both Chrono helpers
have four extra compiler CFI padding bytes each. No clock LSDA was found.
The round and panic slots are checked to their RELATIVE destinations.
Their code remains outside the comparison. All placement addresses are
target observations, with no claim to predict linker order.

## Controls and limitations

A direct reference to the original address gives a 695-byte caller
while retaining the 469-byte lookup. A reference to a new copy matches
all four extents just like the value parameter. Their IR differs, so
the source ownership convention remains unresolved. Shifting only
the timestamp by four bytes preserves the ledger and registration
lengths but changes registration offsets +0x137 and +0x13e. Eight
object mutations include redirecting registration to the ledger,
changing the relocation offset, kind or addend, flipping both timestamp
displacements, and damaging the first or final byte.

No extra registration or gate credit. The scope is the caller connection.
The other targets already have coverage. Compiler search duplication
does not establish final linker folding. The unused-error drops at
0x2c94f00 and 0x3d08df0 remain separate external contracts in this build.
The fallback selector body, other ledger helpers, remaining vtables,
final placement and original build flags remain open. Next join the
shared time type to the error-drop build and compare the exemption
initializer with a unit-valued map.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, GNU ld 2.42,
GNU patch, Python 3.12, Capstone 5.0.7 and pyelftools 0.33. build.sh and
clock.sh record the compiler options. Cargo 1.95.0 runs offline. Use fresh directories. No generated code
or captured executable runs.

```sh
p=research/work-items/RE-008-staking-delegate-registration
for i in a b; do
  bash "$p/build.sh" "reg115-$i"
  bash "$p/clock.sh" "reg115-$i"
done
python3 -B "$p/verify.py" work/reg115-{a,b} > work/reg115.log
cmp "$p/offline.log" work/reg115.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
