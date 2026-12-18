# RE-005 #3912 · SpotDeployAction field and token pair readers

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 1ea4c907f5. Which nested readers of the two buffered
visitors can be established independently of their caller layouts?

## Evidence

Original ELF VAs, ends exclusive. The caller at 0x3b2db30 is the JSON
instance, 0x3b3a5a0 the MessagePack instance, as in
RE-005-i3912-spot-variant-bytes. check.py decodes the direct xrefs.

| FDE | Range | Calls | Inferred role | Raw | Outside relocations |
| --- | --- | --- | --- | ---: | ---: |
| 0x1239fd0 | 0x3b2d160..0x3b2d41b | 0x3b3b3fc, 0x3b3b420 | RegisterSpot tokens | 648/699 | 643/643 |
| 0xe3b580 | 0x3b558b0..0x3b559b7 | 0x3b31532, 0x3b31544 | Genesis fields | 263/263 | 263/263 |
| 0xe3b5a8 | 0x3b55ad0..0x3b55b63 | 0x3b31a1a, 0x3b31a29 | RegisterToken2 fields | 147/147 | 147/147 |
| 0xe3b5bc | 0x3b55b70..0x3b55c81 | 0x3b31f74, 0x3b31f86 | RequestEvmContract fields | 273/273 | 273/273 |

The leaves compare rdx to lengths, then individual bytes at rsi.
They store zero and the field index at rdi and rdi+1. In order the
indices 0, 1 and 2 select token/maxSupply/noHyperliquidity,
spec/maxGas/fullName and token/address/evmExtraWeiDecimals. Static
branch evaluation returns 3 for empty input, each truncated or
extended key and every one-bit change tested (low bit of each byte).
Each leaf has no relocations or LSDA. The object selection follows
the JSON visitor's two symbol references to distinguish same-size
MessagePack implementations.

At 0x3b2d174 the array reader compares the Content tag with 0x14.
It tests for exhausted input or 0x16 before each of two reads through
0x3a9c2d0. At 0x3b2d1e7 and 0x3b2d321 it calls invalid_length.
The latter path shifts the remaining byte count by five and adds
the consumed count. Wrong content reaches 0x3b67750. The vtable
at 0x646f498 points to 0x38db7c0 which references the 20 bytes
"an array of length 2". The excess-length formatter at 0x6473b80
points to 0x5c4ef80. This supports an array payload for this
SideMap instance. A tuple produces 681 bytes, even though the
JSON counterpart is 463 bytes with either shape.

## Implementation and comparison

build.sh builds the locked RE-010-alt-action-deserializers harness
dependencies, then recompiles the independent Rust decoder in work/.
The RE-005-i3912-decoders-unit-layouts consumer keeps SpotDeploy and
a separate TokenSpec use to exercise both formats. It models both
token specs as wrapped, three optional trailing fields as defaulted,
and the hyperliquidity counts and spot as usize. Those choices
describe the experiment. The packet leaves shared source unchanged.
The parent visitors still measure 51,484 vs 51,810 and 61,899 vs
62,386. In particular the target JSON LSDA routes five Vec drop calls
at 0x3b350be, 0x3b350f9, 0x3b35bad, 0x3b363e7 and 0x3b38457 to
cleanup blocks. The default ThinLTO build infers nounwind for those
calls. Parent bodies receive no credit.

Three raw matches and one relocation-qualified match give 1,331
raw bytes of 1,382 and 1,326 of 1,326 outside object relocations.
Only 14 four-byte operands in the array body are masked (three PC32,
ten PLT32 and one GOTPCREL). The target destinations are recorded
in offline.log. Both vtable headers and methods, four direct helper
bodies and panic_in_cleanup through the GOT match outside their own
relocations. The unwind resume PLT destination is checked by address.
CIE, CFI and the 48-byte array LSDA agree. Further helper references,
linker layout and runtime behavior remain open. Two same-shape FDEs
at 0x21d33b0 and 0x579e370 have different token reader destinations
and are excluded. No other helper or twin credit, no gate change.

## Reproduce

Linux x86-64, rustc/Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33. Run at repository root with fresh work paths.
Only the compiler, build dependencies and static checks run. Each
build compares the complete result and bodies.bin with the stored
files. comparison.json includes source and target hashes, raw
differences, relocation fields and compiler unwind records.

```sh
p=research/work-items/RE-005-i3912-spot-fields-array
bash "$p/build.sh" work/spot26a work/deps26a
bash "$p/build.sh" work/spot26b work/deps26b
python3 -B "$p/check.py" --build work/spot26a
python3 -B "$p/check.py" --build work/spot26b
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use --write on the first object check to regenerate. Registration uses
check.py --register and make catalogue. The replay rejects shortened
bodies and mutations near the start, middle and end of fixed code.
Changing the last GOT byte alone retains qualified equality.
Next isolate the five unwind edges without altering enum cleanup.
