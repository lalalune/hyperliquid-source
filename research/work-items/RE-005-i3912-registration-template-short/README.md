# RE-005 #3912 · Short registerTemplate MessagePack writer

Action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT serializer source 98d620e7ae. Can one build recover both mode
checks missed in the shorter OutcomeDeployOperation children?

## Evidence

The ELF .eh_frame extent 0x2902a60..0x29032c2 contains the load
of registerTemplate at 0x2902d5e from 0x450f90 and the call at
0x2902d89 to 0x2900d90..0x290118f. The object PLT32 operand at
+810 names Template. In the same caller +724 reaches the short
[SettleQuestion2 writer](../RE-005-i3912-settle-question-short/).
The checker follows the direct OutcomeDeployAction route and verifies
the 2146-byte caller (1833 raw, 1822/1822 outside relocations) and
equality of the compiled sibling to the previously compared object.

The four keys are id, role, nameAndDescription and keywordToHint.
The role selects question, standaloneOutcome with sideNames, or
questionOutcome with parent. The flag at serializer offset 11 controls
key emission. At 0x2900ead, +285, the comparison is with one and the
branch skips the third key on inequality. The [earlier negative
object](../RE-005-i3912-registration-template/) compares with zero
and skips on equality. Only invalid Boolean values distinguish those
two decisions. Both the immediate and branch opcode are fixed bytes.

## Implementation and comparison

[build.sh](build.sh) extracts the existing serializer for the locked
RE-010 rmp 0.8.14 harness. SideMap wraps a two-element array. Following
the [decoder](../../../src/node115-alt-trading-action-deserialize/src/outcome.rs),
the hint field uses UnvalidatedKeywordToHint around an UnvalidatedMap
with UnvalidatedKeyword keys. Template and SettleQuestion2 share a pair
of UnvalidatedString values in a tuple struct. Both delegate through
Plain<T>. Removing the forwarding wrapper only from SettleQuestion2
gives the 1162-byte Template control. In a separate trial with forwarding
on both and the original hint collection, Template also had 1162 bytes.
This interaction is evidence about code generation. It cannot uniquely
identify the node's type graph. The longer Template in this build
has 1562 bytes versus 1738. Its earlier comparison remains separate.

One registered window, 883/1023 raw, 883/883 outside 24 PLT32 calls
and 11 PC32 literals. All masks are four bytes with addend -4.
No indirect call or vtable operand occurs in this body. The new
[bytes](bodies.bin) differ from the earlier object only at +289 and
+290, changing `41 80 7f 0b 00 74 1e` to `41 80 7f 0b 01 75 1e`.
[comparison.json](comparison.json) records the differences, hashes,
operands, witnesses and unwind data. The checker resolves the full
cross-object symbol at +451 to exactly one UnvalidatedCollection
definition before dropping its variable LLVM suffix. All eleven literal
references agree. The CIE and CFI match for all three measured extents,
with no LSDA. Controls reject changed literals, a truncated body,
an opcode mutation and flips at both ends and either changed byte.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0 and cached
locked dependencies. [offline.log](offline.log) uses the two dependency
directories from [priced template](../RE-005-i3912-priced-template/).
Omit the second argument to rebuild dependencies. Static comparisons
only. Neither the node nor the harness is executed.

```sh
p=research/work-items/RE-005-i3912-registration-template-short
for n in c d; do
  bash "$p/build.sh" "work/hfresh16$n"
  python3 "$p/check.py" --objects "work/hfresh16$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

Only the call with operand +472 reaches a helper matching outside
relocations. At 0x2276370 the collection helper matches 279/287 raw
and 279/279 fixed. Its collect_seq at 0x225afb0 is 1319 bytes versus
1006 compiled. The map and array headers measure 680 versus 713 each,
write_str 1204 versus 1184 and the SideMap helper 359 versus 264.
No credit for parent, sibling, helpers or longer writer. Whole-component
identity, linked data and transitive calls remain open. Next compare
the collection's sequence traversal with the pair-map implementation.
