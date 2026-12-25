# RE-005 #3912 · FixedBytes extension visitor at 0x4e2f7a0

Action-wire dependency, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference bbe6537039. Can the 419-byte extension visitor be
reproduced with the actual rmp-serde child and its cleanup paths?

## Evidence

ELF virtual addresses, exclusive ends. The call at 0x47aac8f in
[0x47aaa80, 0x47aace0) reaches [0x4e2f7a0, 0x4e2f943). The
[earlier packet](../RE-005-i3912-action-wire-ownership-ext-sequence/)
grounds the EvmTxHash connection and retains the 341-byte negative.
That packet explains why the extension path cannot produce 32 u8s
from an ordinary initial cursor. This comparison covers compiled
code on that path only. It says nothing about rejecting normal hashes.

At +0x30 a phase of 2 before the end of the 32-byte loop takes the
length-error path. The two call fields at +66 and +187 (decimal)
select 0x47d01f0. Its tag 9 supplies a byte. The extra-element probe
after 32 successes rejects an additional byte as length 33. On an
error from that last probe the cleanup table at 0x917708 selects
+303 for tags 0 and 1, +105 for 2 through 4 and +318 for 5 and 6.
The first path passes a pointer to the I/O error at rsp+40. The
last checks allocation size before the sized free. The replay
checks all seven table entries against object relocations and
instruction boundaries, including the repeated destinations.

## Implementation and controls

The [probe](probe.rs) adapts the repository's MIT FixedBytes visitor
from RE-011-alt-evm-decoders, with an explicit cursor move, a loop
over the destination and an outlined length error. The [build](build.sh)
uses the RE-010-alt-action-deserializers harness and its lock. It
outlines the extension child in a scratch copy of rmp-serde 1.3.0.
It takes the address of the specialized visitor as a function pointer
and makes conversion of an I/O error to a boxed error available.
These are compilation hypotheses. The boxing operation provides a
drop entry in a trait object vtable outside the measured function.

Two clean builds give the same 419 bytes. Omitting the visitor pointer
gives 416 bytes and loses the result pointer move at +163. Omitting
the boxed conversion as well gives 408 bytes. That build passes the
I/O error by value and lacks the two single-byte stores at +268 and
+272. Neither control is registered. The replay rejects a one-bit
change at each byte of the target and switch and both length changes.

[The record](census.json) retains raw differences, instruction
operands and helper hashes. Of 419 bytes, 385 agree raw and all 379
outside ten four-byte PC32, PLT32 or GOTPCREL fields agree. Each
field has addend -4. [The log](offline.log) records 12 equal CFI
rows and a raw-equal 40-byte LSDA with five call sites. The PLT
jump reaches the _Unwind_Resume import at slot 0x64ee178.

The 291-byte extension child, 56-byte result cleanup and 20-byte
cleanup panic qualify locally. The replay also checks their 12
operands including the Expected formatter slot at 0x6497948+24.
Two local helpers have different extents. The length helper is
20 versus 168 bytes and the I/O error drop is 173 versus 209.
Separate registered builds qualify at 0x4e333d0 and 0x4e509c0.
The former is a FixedVisitor sequence closure in the alloy-primitives
census. The replay independently checks these bodies, the result
drop, panic and sized free. No helper or twin credit. Original
partitioning, deeper formatting and allocation dependencies,
external unwinding and whole-program identity remain open.
The next comparison should recover the inlined length formatting
inside the closure at 0x4e333d0 in this same build. No gate change.

## Reproduce

Linux x86-64, rustc 1.95.0, ThinLTO, release overflow checks, four
final codegen units, Python 3.12, Capstone 5.0.7, pyelftools 0.33,
GNU readelf 2.42. Static only. Neither captured nor rebuilt programs run.

```bash
set -eu
export CARGO_BUILD_JOBS=5
p=research/work-items/RE-005-ext-reader-4e2f7a0
for tag in a b drop neither; do
  case "$tag" in a|b) mode=both ;; *) mode=$tag ;; esac
  bash "$p/build.sh" "work/vis86$tag" "$mode"
done
python3 -B "$p/census.py" work/vis86{a,b,drop,neither} >work/vis86.log
diff -u "$p/offline.log" work/vis86.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```
