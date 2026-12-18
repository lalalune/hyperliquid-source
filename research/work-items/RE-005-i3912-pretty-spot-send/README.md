# RE-005 #3912 · SystemSpotSend in pretty JSON

Component `action-wire` on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b6747aa7f3cec2929d6515218ad04e8b5066b4b2 with the lane's
pretty-sub-transfer comparison profile. The bounded question is whether
one writer explains the different load sites for the two integer fields
and the fixed destination buffer. One complete FDE qualifies outside
relocations. No helper or twin credit and no gate change.

## Evidence

All addresses are ELF VAs. FDE 0xef56e0 covers [0x46cb840, 0x46cbc86).
The direct call at 0x36b0d1c in 0x36aef70 follows an eight-byte advance
of the payload pointer. The caller and compiled driver both select Action,
SystemSpotSend, type and SystemSpotSendAction with lengths 6, 14, 4 and
20. The last string is the tag value. See census.json for both dispatch
blocks, CFI, operand destinations, literals and body digests.

At +40 the serializer passes SystemSpotSendAction and count 3 to
0x471ba50. All three keys use 0x4713ba0.

| Key and call offset | Payload evidence | Next helper |
| --- | --- | --- |
| destination +116 | +131 forms payload +16. Three overlapping zero stores cover 42 stack bytes. ESI and ECX supply 42 and 20 at +204 | 0x3ee7590 at +217, nonzero result exits |
| token +251 | +313 reloads the writer, +317 reads word 0 | 0x4301950 at +325 |
| wei +407 | +388 reads word 1 before loading the key | 0x46ef580 at +481 |

driver.rs models the destination with the repository's hexadecimal writer,
token as a newtype and wei as a copied u64. The type names and original
wrapper definitions remain inferences. Other variants supply codegen
context. The model only covers this writer. It establishes no validation
or transfer behavior.

## Implementation and comparison

build.sh uses the locked RE-010 rmp0814 harness, rustc 1.95.0, two
codegen units, ThinLTO, optimization level 3 and checked overflow.
profile.py specializes a temporary serde_json 1.0.154 copy to borrowed
writers, outlining the key, syntax and decimal helpers. These are build
choices. The captured image enters only the static comparison.

Two clean builds agree on bodies.bin and census.json. The full object
matches 987 of 1,094 bytes raw. Object and linked body each match 982
of 982 bytes outside 28 four-byte PC32, PLT32 and GOTPCREL fields with
addend -4. CIE and CFI agree with no LSDA. The bare-u64 token control
gives a 764-byte function, so no partial comparison is counted. Replay
rejects truncation, flips one bit per byte and checks that every masked
mutation changes a resolved destination.

## Limits

All three memcpy operands resolve through a GLOB_DAT slot, including
the RBP load used at +680. No vtable call was identified. Both node
decimal helpers use the same 200 decimal-pair bytes as the single build
helper. In both cases +277 and +278 differ, using unsigned greater than
20 versus at least 21. Syntax and panic helpers agree outside their
own relocation fields. Syntax unwind remains open. Panic locations
move by eight lines. The tagged struct, key and reserve helpers differ
in size (build/node 832/784, 522/520 and 127/142). The encoding wrapper
is a five-byte jump to a 311-byte routine in the build. The node calls
a 260-byte function. Its semantics, nested helper bindings, placement,
external implementations and whole-ELF identity remain open. Next
compare the address encoder's size checks with the projected helper.

## Reproduce

From the repository root with cached dependencies and fresh directories,
run the following offline commands. The recorded builds used an identical
driver and scripts staged under work/. The ELF reader and helper comparison
are from RE-005-i3912-tagged-order-arms.

```sh
d=research/work-items/RE-005-i3912-pretty-spot-send
bash "$d/build.sh" work/sp19a
bash "$d/build.sh" work/sp19b
python3 -B "$d/census.py" --builds work/sp19a work/sp19b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write on the dual comparison to regenerate the records. Initial
registration uses `python3 -B "$d/register.py"` and `make catalogue`.
