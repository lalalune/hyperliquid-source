# RE-007 · Spot fee and rebate pools at 0x3d4e560

Risk #3916, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference base 92966d3548. Can Rust reproduce both the optional
converted amounts and the ordered writes in the clearinghouse helper
called by the two settlement paths?

## Evidence

ELF VAs. The .eh_frame FDE [0x3d4e560,0x3d4e8ff) spans 927 bytes.
0x3c0c8b0 + 0xb18 and 0x3c0e500 + 0x832 call it directly. The
first caller tests the first flag at 0x3c0d3dd before subtracting the
first payload. The second supplies ecx=1 at 0x3c0ed2a. For the side
interpretation see RE-010-node115-exchange-spot-{settlement,outcome-fees}.
Here ask=true refers to the raw side byte of one. The earlier
SpotFillDeltaAccumulator::record_fill calls that input is_bid.

Observed instructions and offsets from the function entry:

* The four returned words go through rdi. rsi addresses the four pool
  words. rdx supplies a pointer to the token index, cl the side, r8 the
  price and r9 the input record. Metadata arrives on the stack.
* Nonzero input +96 selects pool +0 when cl=0, +8 otherwise. Nonzero
  input +104 selects +24 when cl=0, +16 otherwise. Only the +0 and
  +16 cases convert. Both check the index against metadata +40 and
  use a token at [metadata+32] + 344*index. Calls at 0x3d4e5e4 and
  0x3d4e689 pass token+48 to 0x3c4b280. Unsigned mul then division
  through GOT 0x64dfaf8 use the full product. A high quotient word
  reaches cl_trait.rs:940:73 via 0x3d4e7c8. No zero divisor guard is
  visible. The candidate assumes a nonzero price.
* At 0x3d4e766..0x3d4e774 the presence words track nonzero **inputs**.
  A quotient of zero still has presence one. Payload validity when
  absent is unspecified. The first two adds branch on carry before
  storing at 0x3d4e63a and 0x3d4e6d8.
* The last three additions share pool +16+8*side. The first takes
  input +8 if bit zero at +0 is set. The second takes +64 if the
  signed subtraction of +40 from zero has no overflow, excluding
  exactly 0x8000000000000000. The last takes +112 when nonzero.
  Referral, builder and trial are inferred names from the settlement
  callers. The code tests no other bits of the referral tag here.
* Five carries lead to five different cl_trait.rs locations, in
  operation order 995, 1003, 1015, 1023, 1031. Each constructs tag
  0xc3 and calls through GOT 0x64df6a0 with the 43-byte Result unwrap
  message. Earlier pool writes precede the failing operation. The
  vtable at 0x6479d10 gives drop 0x3d57b80, size 112, alignment 16
  and method 0x46ef6d0. Error names and other arms are stand-ins.

## Implementation and comparison

fill.rs is an independent std-only probe. The checked scale expression
uses the approach in src/node115-first-party-byte-census/src/assets_wave3.rs
(MIT). Its 140-byte object matches that packet's offset 120683 and is
equal to the target outside two real RELA fields at 130 and 136.
This is an existing assets window and receives no new registration.

Two builds give the same complete accumulate STT_FUNC, 927 bytes, the
FDE extent. All 771 bytes outside the 39 compiler relocations equal the
target. The remaining 156 bytes are relocated operands. records.json
lists each with the target address observed there. Those addresses are
measured, not independently predicted, so this is a relocation-qualified
match and not a raw-equal one.

An earlier version had 921 bytes and an extent mismatch. It put the
narrowing to u64 and its unwrap in one closure. LLVM optimizes that
closure first and sinks the truncation past the overflow test, so the
inlined copy keeps an edge block and the pool offset is zeroed there.
The target zeroes ebp at +0x8c, in the division block. Returning
Option<u64> from quotient, with the unwrap in an inline(always) caller,
gives the direct edge and the target's spills. The helper split is
inferred from that code. The single Location for both quotient unwraps
(0x6479cc8, line 940) and for both token unwraps (0x64768d8) agrees
with shared helpers. Their names are inventions.

check.py rejects all 6,168 single-bit flips outside the relocations,
a one-bit change in each of the 156 operand bytes, truncation and extension.

## Exception paths

The FDE at 0x125b858 points to LSDA 0x305378. unwind.py uses
tools/unwind_compare_115.py. CIE, rust_eh_personality, types, action
filters, the 13 call sites and the whole LSDA are equal. The call frame
programs are equal after removing four trailing DW_CFA_nop bytes, which
pad the last FDE of an object. 1,224 single-bit changes are rejected.

Open questions include actual error formatting, drop and division
bodies, whole record layouts, independent operand placement and full
component ownership. Next place the 39 operands without reading them
from the target.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python
3.12. No Cargo dependencies. build.sh uses
edition 2021, opt-level 3, overflow checks on, one codegen unit.
Only the independently authored tests execute. They cover both
directions, zero and sub-unit results, invalid metadata, overflow
and the five carry exits in both directions. Pass --write to run.sh only when regenerating the records.

```sh
p=research/work-items/RE-007-risk-spot-pools
bash "$p/run.sh" > work/pools.log
# The Rust test runner reports elapsed time. Compare the static portion.
sed -n '/^node #115/,$p' "$p/offline.log" > work/pools-expected.log
sed -n '/^node #115/,$p' work/pools.log | diff - work/pools-expected.log
sha256sum -c "$p/MANIFEST.sha256"
objdump -d -Mintel --start-address=0x3d4e560 --stop-address=0x3d4e8ff artifacts/node/115/hl-node
python3 -B "$p/register.py"
make catalogue
make verify catalogue-check
```
