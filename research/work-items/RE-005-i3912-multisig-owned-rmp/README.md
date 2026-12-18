# RE-005 #3912 · Owned MessagePack MultiSig payload at 0x3c26dd0

Component action-wire. Linux x86-64 node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Verification base 3ab27147e4, serializer sources df04e8870d. Can the MultiSig writer
and its two address calls be reproduced without counting the other
dispatcher copy?

## Evidence

The [previous call survey](../RE-005-i3912-action-dispatch-calls/operands.tsv)
identifies two arm 52 calls. At 0x36b3f80, entry 52 in the signed table
at 0x79a0cc selects 0x36b647f. After advancing RSI by eight, the block
loads Action, MultiSig, type and multiSig. The E8 at 0x36b64e4 calls
0x3c26dd0..0x3c27285 (exclusive end, 1205 bytes). The compiled caller
uses offset 9566 for the displacement versus 9573 in the node. Using
9566 in the node fails. Aligning the 106-byte blocks at their starts
matches all instructions outside four literal addresses and the call
displacement. Each literal and length agrees. The callers differ in
size, 10614 versus 10621, and receive no credit.

In the child the first two calls write the tag. The signatureChainId
literal at +201 precedes the integer formatting call at +325. The
UnvalidatedCollection operand at +423 precedes the signatures writer
at +442. The nested record supplies multiSigUser at +653, outerSigner
at +718 and action at +779. The calls at +691 and +752 reach separate
114-byte functions at 0x4200580 and 0x422f800. The last nested field
calls back into 0x36b3f80 at +812. Offsets refer to displacement fields.

## Implementation and comparison

[build.sh](build.sh) uses the MIT Action serializer and the locked RE-010
harness with the same rmp-serde inlining experiment as the
[price packet](../RE-005-i3912-reference-prices-rmp/). Both builds
inline the nested payload serializer. The control keeps the shared
Address implementation and produces 1229 bytes. Separate out-of-line
Rust wrappers forwarding the two 20-byte values to their fixed-width
serializer produce the matching layout. This models these MessagePack
calls only. Neither the original wrapper names nor the applicability
of this forwarding behavior to other serializers is established.

[bodies.bin](bodies.bin) has one compiler body. [comparison.json](comparison.json)
records the caller blocks, negative body, hashes, operands and unwind
checks. 1127/1205 bytes agree raw, 1109/1109 outside 19 PLT32 calls
and five PC32 literal fields of four bytes each, all addends -4.
The six helpers at 0x41c6610, 0x3ee76a0, 0x41a6d10, 0x4200580,
0x422f800 and 0x43bd910 match across their full FDEs outside relocations.
These account for 18 calls. The remaining call is the recursion above.
CIE and CFI checks pass without padding changes. The 935-byte collection
helper has 44 LSDA bytes. No helper is registered here.

The other arm calls 0x2d452c0 from 0x2bcbbf0 at displacement offset
9565. The same object also gives 1111/1205 raw and all fixed bytes
there. Every direct call destination differs, including the recursive
edge. Its string writer at 0x25e8bf0 has 650 bytes versus the compiled
532. This second comparison receives no credit.

## Reproduce

From the repository root on Linux x86-64 with git history, Python 3,
Rust 1.95.0 and cached locked dependencies, use fresh directories.

```sh
p=research/work-items/RE-005-i3912-multisig-owned-rmp
for n in c d; do
  bash "$p/build.sh" "work/msp21$n"
  python3 "$p/check.py" --objects "work/msp21$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records the two runs under work/msp21
using independent [dependency caches](../RE-005-i3912-priced-template/).
The checker rejects literal corruption, changed endpoints, a changed
call opcode and truncation. No driver or captured binary was executed.
No signing or key material was used.

## Remaining gaps

The payload has no vtable operand. Nested calls, GOT slots, panic
data, recursive dispatcher identity and final linking remain open.
No gate change. Next isolate the string writer layout for 0x2d452c0.
