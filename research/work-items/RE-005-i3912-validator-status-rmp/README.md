# RE-005 #3912 · ValidatorL1StatusAction in the lower MessagePack dispatchers

Component action-wire. Linux x86-64 node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source df04e8870d, harness at ef9306fec7. Which children implement the two
[unresolved arm 23 calls](../RE-005-i3912-action-dispatch-calls/operands.tsv)?
The [RMP field survey](../RE-005-i3912-action-rmp-fields/operands.tsv)
already identifies both destinations. This packet compares their complete bodies.

## Evidence

| Dispatcher | Jump table | Call | Payload FDE (exclusive end) | Raw | Outside relocations |
| --- | --- | --- | --- | ---: | ---: |
| [0x2bcbbf0](../RE-010-i3912-action-serializer-2bcbbf0/) | 0x6095dc | 0x2bcddad | 0x2bc9200..0x2bc93dd | 445/477 | 445/445 |
| [0x2bce570](../RE-010-i3912-action-serializer-match/) | 0x60974c | 0x2bd072d | 0x2bc93e0..0x2bc95e4 | 477/516 | 476/476 |

Both signed table entries at index 23 select the instruction 101 bytes
before the call. Each block advances RSI by eight. The four literal
operands at +8543, +8564, +8585 and +8606 in each dispatcher supply
Action, ValidatorL1Status, type and validatorL1Status. Their lengths
are 6, 17, 4 and 17 bytes. The E8 displacement at +8638 reaches the
respective child. Both compiled Action functions have those four
strings and the corresponding child symbol at the same offsets.
These callers have 10614 bytes against 10613 here. They have separate
comparisons linked above and receive no credit here.

The first child uses the flag at serializer offset 27 to select
0x82 (map) or 0x92 (array). At 0x2bc92a7 and 0x2bc92bb the named
path writes 0xa1 and 0x76 for key v. The second child reads offset
11 and passes two to 0x25e7670 or 0x25e7940. It references v at
0x60c488. The option checks at 0x2bc92c6 and 0x2bc94a7 compare with
one. The present case takes the following 20 bytes and passes a
42-byte buffer through GOT slot 0x64e4d08. Its R_X86_64_RELATIVE
addend is 0x2eabb50. The absent path writes nil at 0x2bc9328 and
0x2bc9550. A string writer result other than two takes an error exit.

## Implementation and comparison

[build.sh](build.sh) uses the MIT serializer and locked RE-010
rmp-serde harness. It puts the single-field serializer in the Action
module with an explicit out-of-line method. A Vec of u64 keeps the
reserve layout arguments live. Both settings use the same other
payloads, including the shared Hash model and fixed-width inline
serializers used in the [withdrawal build](../RE-005-i3912-withdrawal-rmp/).
The control uses the derived implementation in its original module.
That yields 480 and 519 bytes. It has an extra mov rax,rbx before
the epilogue at +314 and +329 respectively. The codegen-unit layout
and original Rust wrapper are unknown. The [other 519-byte writer](../RE-005-i3912-tagged-arm-l1status/)
has its own caller and receives no credit in this packet.

[bodies.bin](bodies.bin) contains two distinct compiler bodies. The
[record](comparison.json) retains both negative sections, the 106-byte
caller blocks, hashes, raw differences, relocations and all operand
destinations. The first masks seven PLT32 calls and one GOTPCREL call.
The second masks eight PLT32 calls, one GOTPCREL call and one PC32
key. Each field is four bytes with addend -4. Both full bodies and
three helpers have equal CIE and CFI, no padding delta and no LSDA.
The checker rejects changed strings, fixed bytes, call opcodes,
both boundary mutations and truncation.

## Reproduce

From the repository root on Linux x86-64 with git history, Python 3,
Rust 1.95.0 and cached locked dependencies, use fresh output directories.

```sh
p=research/work-items/RE-005-i3912-validator-status-rmp
for n in c d; do
  bash "$p/build.sh" "work/status17$n"
  python3 "$p/check.py" --objects "work/status17$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records the two builds under the scratch
packet name work/second17 with the separate dependency caches from
the [priced template builds](../RE-005-i3912-priced-template/).
Neither driver nor captured artifact was executed.

## Remaining gaps

The borrowed header pair and growth function at 0x231dc90 match
outside relocations. The two string writers have 532 versus 650 and
1270 versus 1184 bytes. Reserve at 0x231e050 has 127 versus 142
and hex conversion has 558 versus 398. The payloads have no vtable
operand. Nested calls, data closure, final linking and identity remain
open. No gate change. Next isolate the reserve helper codegen split
that produced the matching 142-byte version in the withdrawal build.
