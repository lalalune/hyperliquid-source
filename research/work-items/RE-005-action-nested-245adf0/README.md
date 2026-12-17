# RE-005 #3912 · Which field writer does ValidatorSignature call twice?

Component `action-wire`. Static Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source tree 565461e0c1 plus the [12 plain-frame writers](../RE-005-action-writer-frames-2406120/),
[four Content writers](../RE-005-action-content-25d4cb0/) and
[callee search](../RE-005-action-callees-2407270/).
All addresses are ELF VAs with exclusive ends.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

[Disassembly](offline.log) shows calls at 0x23bd78e and 0x23bd7ad in
[0x23bd710,0x23bd7dc). The two Rust PLT32 operands at +127 and +158
resolve independently to 0x245adf0. Its four compatible definitions
match 1,544 fixed bytes of a 1,716-byte FDE. No other lane FDE matches.
Placing both operands brings the writer from 198 to 204 equal bytes.

| Caller and operand | Unique FDE start | Fixed bytes / extent |
| --- | --- | ---: |
| 0x23bd710 +127, +158 | 0x245adf0 | 1544 / 1716 |
| 0x25d4fb0 +23 | 0x2507200 | 205 / 241 |
| 0x25e2390 +55 | 0x260ffd0 | 214 / 238 |
| 0x25e2390 +136 | 0x2276da0 | 879 / 935 |

The three additional calls from 0x2415ec0 +230 and 0x241b6b0
+377 and +463 have two initially compatible helpers. Both agree on
512 fixed bytes of 552. The four PLT32 references in each compiled
format_escaped_str_contents definition name one RawVec reserve symbol.
Use that exact symbol, including the LLVM suffix, in the corresponding
build of the external writers 0x2408240 and 0x240a700. Their matching
sites point only at 0x231e050. The first witness alone supplies three
sites when the second lacks that build. All four calls in
[0x25bf330,0x25bf558) go there. The candidate at 0x159cbe0 instead
calls 0x14cac50 four times. This excludes it before decoding the
three caller operands. See the reserve map in comparison.json and
the [RE-002 helper comparison](../RE-002-node115-json-string-writers-link/).
The shared reserve binding across codegen units is an inference.

For residual PC32 strings in these seven callers, require two or more
distinct external, non-reused RE-010 lane FDEs with the same full
literal, verified extent, qualified source body and matching data.
All addresses must agree. Three qualify, namely profiles at 0x459b68,
DecimalString at 0x5eec28 and UnvalidatedCollection at 0x5eebc4.
Keep short Abstraction literals masked. In particular 0x2416090
reuses a compiler body and cannot serve as independent evidence.

### GroupingSerde at [0x241b6b0,0x241bb99)

[grouping.py](grouping.py) supplies five more bindings in addition
to the two JSON helper calls. This brings raw text from 1,232 to
1,257 of 1,257. None of the five predictions use the corresponding
operand from this writer.

* For +538, both 0x243bf10 and 0x25fb8f0 match the fixed bytes of
  itoa's u32 writer. The complete symbol with LLVM suffix is also
  called at 0x25ac6f0 +80, with global definition in the same link
  unit. It predicts 0x243bf10 across five objects. The other entry
  0x25afb10 +80 targets 0x25fb8f0 and lacks the matching full symbol.
* Concatenate the four compiler names in [declaration order](../../../src/node115-alt-trading-action-serialize/src/types.rs).
  Three copies exist in .rodata. Requiring the two already placed middle
  names at +364 and +114 selects one run, with na at 0x5ed208
  and p at 0x5ed220. This is a pool layout inference for this enum.
* For +1247 and +1253 use the same unlinked 24-byte Location contents
  and following panic_const_add_overflow symbol in ValidatorSignature
  at 0x23bd7e0 +550, ValidatorSet at 0x23cb860 +550 and RateCurve
  at 0x23ccbc0 +324. The pairs agree on 0x64301a8 and 0x64df520.
  The pointed-to data do **not** match in full. Line 2022 column 9
  agree, while path length is 91 in Rust and 59 in the node. The
  filename relocation and GOT contents remain open. See the grouping
  records in objects.json and comparison.json.

These are compiled checks of the calls. No additional window or
callee ownership credit. [objects.json](objects.json) has the 40 caller
alternatives, 25 definitions, object hashes, raw code, bindings and
ordered relocations. [comparison.json](comparison.json) gives all FDE
hits, nested destinations, caller differences, predictions and masks.
[placed.bin](placed.bin) includes only the six improved callers.

## Implementation and controls

[nested.py](nested.py) selects all 13 residual PLT32 fields from the
16 writers. It follows the full relocation symbol in the caller object
or an externally visible definition of the same build and binary. Search
complete FDEs starting in [0x1400000,0x2624460), excluding the 75 earlier
payloads and the 16 writers. Check extent, fixed bytes and available
literal/table contents. Union all surviving candidates for the site before testing
the caller's displacement. Require exactly one address to place S − P − 4.
A conflicting observation fails. No target instruction is copied.

All 30 initial object/FDE matches reject a bit flip outside relocations. All sixteen
placements reject a one-byte shift. Seven writers reject an opcode change.
At 0x23cb720 +162 the Rust definitions are 1390 and 1424 bytes against
667 at 0x220a740. At 0x25e4490 +407 the candidate is 2194 versus 2233
at 0x25e92f0. Two other calls each have two surviving FDEs. All four
remain masked. These results leave nested symbols, GOT and data identity,
callee unwind and the full component denominator open. No gate change.

## Reproduce

Use [the original RE-010 build tree](../RE-005-action-payload-links-24064f0/README.md#reproduce)
pinned at 9ec94ebe8c for the two Rust builds. Use absolute paths to those
objects when replaying in the current checkout.
Linux x86-64, Python 3.12, pyelftools 0.33, rustc 1.95.0. From the root, use fresh
directories. Repeat the first three commands with new directories to
check both clean builds. The pinned RE-010 harness uses locked offline
Cargo, four jobs, ThinLTO, opt-level 3, overflow checks, save-temps and
target x86_64-unknown-linux-gnu. Both runs reproduce all three hashes.

```sh
d=research/work-items/RE-005-action-nested-245adf0
python3 -B research/work-items/RE-005-action-writer-frames-2406120/place.py --build work/plain
python3 -B research/work-items/RE-005-action-content-25d4cb0/content.py --build work/content
python3 -B "$d/nested.py" --objects work/plain/{DEFAULT6,INLINE4,INLINE7} work/content/{DEFAULT2,DEFAULT3}
python3 -B "$d/nested.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x23bd710 --stop-address=0x23bd7dc artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x241b6b0 --stop-address=0x241bb99 artifacts/node/115/hl-node | grep -E "call|lea "
for a in 0x159cbe0 0x25bf330; do
    objdump -d -Mintel --start-address="$a" --stop-address=$((a+552)) artifacts/node/115/hl-node | grep -w call
done
python3 -B -m unittest tests/test_alt_action_serializers_115.py
make verify catalogue-check
```

## Result

Nine PLT32, six PC32 and one GOTPCREL placements. The summary
counts three external literals separately from the four non-call
GroupingSerde fields. 3,785 to 3,841 equal bytes over the seven callers (3,887 bytes total).
Two raw and five qualified. Next investigate the 667-byte sequence
helper at 0x220a740.
