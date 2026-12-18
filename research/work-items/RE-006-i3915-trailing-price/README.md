# RE-006 #3915 • How is the trailing trigger price adjusted?

Orderbook, static Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b462817d9f plus [children](../RE-006-i3915-children/) and
[trailing text](../RE-006-i3915-trailing-text/). ELF VAs, exclusive ends.
This is a supporting comparison of the caller. One unmatched FDE,
zero raw or placement matches at whole-function scope. No registration,
no gate change. The narrower region receives no byte credit.

## Evidence

Child lookup calls 0x58eeb20 at 0x5944849. Tag 2 calls 0x58ecac0 at
0x58eeb50 and skips this path. Otherwise 0x58eedec renders the condition
via 0x5a20e80. The actual trigger price is computed separately from the
same order and stored at row +0x80 at 0x58ef11c.

* 0x58eedf1 reads best at +0xd0. Zero leads to 0x58ef06c with a zero
  double. 0x58eee0b reads one byte at +0xb8. This contrasts with the
  condition text's dword comparison. The model covers canonical 0/1 flags.
* In absolute mode, a set direction (+0xb2) subtracts +0xc0 from best.
  The branch at 0x58eee34 consumes the flags of the subtraction and
  requires a strictly positive result. With direction clear, carry on
  addition at 0x58eee47 also selects zero. Neither path wraps the price.
* Otherwise divide the unsigned delta converted to binary64 by
  -100000 (set) or +100000 (clear), add one, multiply by best converted
  to binary64, and round. Calls at 0x58eeef6 and 0x58eef84 use GOT
  0x64e1890 resolving to [round at 0x63efe40](../RE-004-i3908-spot-meta-and-px-diff/relative-spot-native/).
  The finite conversion clamps into the u64 range. The compare and
  adc at 0x58eeff6..0x58eeffe enforce a minimum of one. Thus best 10
  with absolute decrease 10 yields no trigger, while a 100% relative
  decrease yields one unit. Even a zero relative adjustment passes
  through binary64 and can lose low bits above 2^53.
* At 0x58ef003 valid prices use the same two-token decimal difference
  as the text. 0x58ef06c saves the double across the kind-name call.
  The terms best, activation, retracement and direction are inferred
  from that text and the dataflow. No order execution is claimed.

## Full comparison and controls

[mapped.rs](mapped.rs) reuses MIT key, metadata and scaling projections
from [spot TWAP](../RE-004-node115-spot-twap-compiled/harness/src/lib.rs),
finite conversion from [relative prices](../RE-004-i3908-spot-meta-and-px-diff/harness/l1/src/px_diff.rs)
and the child allocator. A repr(C) result trial gave 1796 bytes.
Changing the output to Rust field layout, binding the coin first,
using a String newtype and separating conversion of the relative
delta reproduced the 1889-byte extent. This does not identify private
source types.

[replay.py](replay.py) compares the entire 0x58eeb20..0x58ef281 FDE to
one STT_FUNC from each of two fresh builds. 1459/1889 bytes agree raw,
1655/1889 after placing all 58 ELF PC32, GOTPCREL and PLT32 fields by
S+A-P. The last character of PURR/USDC has A=+4, the rest A=-4.
The target-informed bindings check literals, GOT destinations and
symbol roles. Seven metadata panic references use role bindings to
four target Locations. The independent Rust path and coordinates
differ. The CIE, 84-byte FDE and 80-byte LSDA match after placement.
[offline.log](offline.log) retains both complete candidate forms, all
raw differences, target digest, residual offsets and binding records.

All 695 bytes at 0x58eedf1..0x58ef0a8 agree after placing 22 fields.
This includes the interleaved cold name allocation. All 695 single-bit
changes and 22 destination shifts fail. The full caller has 234 remaining
byte differences in two groups. No mask removes them.

1. Branches at 0x58eebbd and 0x58eec77 lead to the same token unwrap
   and saturation operations in reverse block order at 0x58ef1b9..0x58ef1d2.
   The verifier follows each branch and compares resolved RIP operands.
2. The rebuilt publication sequence at 0x58ef0a8 advances r14 by 0xa1.
   The target instead uses explicit displacements at 0x58ef169 and
   0x58ef177. Comparing effective addresses gives the same final 17-byte
   copy and ordered stores. This instruction check ignores dead flag
   effects of the add. Four additional corruptions of the two branches,
   address advance and panic target fail.

The unsafe archive boundary assumes compatible lookup, kind and
builder contracts. Local normal and describe wrappers model internal
calls, with target destinations assigned to the respective roles.
These bodies, final linking, arbitrary metadata, all tags and unwind
execution remain outside this check. Next isolate which inlining
context places the two cold blocks in target order and compare the
remaining tag-2 builder at 0x58ecac0.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7.
Direct rustc 1.95.0, edition 2024, PIC staticlib, opt-level 3, overflow
checks, ThinLTO, four codegen units and save-temps. Only Rust unit
tests of the adjustment and layout run. No external Cargo dependencies.

```sh
d=research/work-items/RE-006-i3915-trailing-price
(cd "$d" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 --edition 2024 --test "$d/mapped.rs" -o work/price-test
work/price-test
python3 "$d/replay.py" >work/price.log
diff -u "$d/offline.log" work/price.log
objdump -d -Mintel --start-address=0x58eeb20 --stop-address=0x58ef281 artifacts/node/115/hl-node
```
