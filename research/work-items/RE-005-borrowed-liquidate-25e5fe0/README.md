# RE-005 #3912 · Liquidate in the borrowed MessagePack writer

Component action-wire. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the tagged Liquidate serializer, including both fallible header writes,
be reproduced with the derived payload and a borrowed writer? All addresses
are ELF virtual addresses. Static analysis only.

## Observations

The [arm record](../RE-005-node115-reference-actions/arms.tsv) identifies
the block at 0x2bd00f1 inside 0x2bce570. It adds eight to the payload
pointer and loads Action, Liquidate, type and liquidate. The call at
0x2bd0156 reaches [0x25e5fe0, 0x25e63c5), FDE 0xd2c0d8. The
[census](census.json) retains both caller blocks from the first literal,
all operands, hashes and unwind bytes. The [object body](bodies.bin)
includes each original unlinked relocation field.

* At +30 the descriptor supplies the serializer at +64. Its byte +11
  selects map 0x84 or array 0x94. The first word points to a vector.
  Both paths compare length and capacity. At equality, the growth
  call uses the larger of eight and double the old capacity. Failure
  selects 0x2600000003 at 0x25e62c7. Success reloads the length and
  repeats the capacity check before storing the marker. The second
  slow path calls 0x231e050.
* The tag key and user, defaultLiquidator and request keys are conditional.
  The tag value is unconditional. All five calls to 0x25e8750 test
  result 2. Both Address writes pass length seven and reference payload
  +32 and +52. Their success word is 0x8000000000000004.
* At 0x25e615c a first payload word of 0x8000000000000002 selects
  Isolated, index 1. The one-field variant uses asset and payload +8.
  Cross, index 0, uses liquidator_to_assets and the unadjusted payload.
  The two calls to 0x2278880 pass LiquidateRequest with length 16.
  No indirect transfer or vtable operand appears in the parent.

## Reconstruction and controls

The [probe](driver.rs) uses the MIT payload and hex model from
`src/node115-alt-trading-action-serialize` at 2eb80429e5, adapted as in
the owned Liquidate probe. The second enum arm only retains a dispatch.
The private map layout, concrete asset wrapper and error types are inferred.
The [build](build.sh) uses the locked RE-010 dependencies and temporary
copies of vendored serde 1.0.229, rmp-serde 1.3.0 and rmp 0.8.14.
It inlines the tagged and delegated struct starts and the array and map
length writers. It keeps the newtype, struct variant and variant field
methods out of line. Taking the tagged serializer function pointer in
the caller preserves its return convention. Omitting that operation
gives 994 bytes, missing the return pointer move at +770 and changing
branch distances. This control gets no credit. These are probe choices,
and the original codegen unit partition remains unknown.

Two independent builds give the same object body and [results](offline.log).
One complete function qualifies, 910/997 raw and 893/893 outside 15 PLT32
and 11 PC32 fields of four bytes each with addend -4. No raw-equal body.
The [checker](census.py) verifies both linked and object bytes, literal
contents including the user symbol at offset four within its section,
and each call's symbol and destination. The CIE and FDE program agree
after excluding CIE distance and initial PC. Neither has an LSDA.
Placing the checked operands in a scratch copy reproduces all bytes.
A one-bit change at each byte breaks comparison or changes a destination.
Both one-byte extent mutations fail.

The same builds qualify five previously registered helpers, recorded
without extra windows. Making Asset transparent changes the local
Isolated field from 124 to 134 bytes. It passes the dword to write_uint
at 0x25e9c70. Keeping the hex writer in the driver with an escaping
function pointer gives a 217-byte Address newtype helper with two
direct calls. Compiling the same routines in a separate crate yields
219 bytes and two GOT references. Both target slots are 0x64e4d08
with relative destination 0x2eabb50. The alternate error path refers
to the 14 bytes of `expected tuple` at 0x5f3c3c.

Cross field 0x21f3f50 calls the same string,
growth and reserve instances and reaches collect_seq at 0x2229530 in
the target. The two allocation helpers agree outside the recorded
PLT32 and GOTPCREL operands. The census records GOT slots and relative
destinations. Allocator, error, hex, write_uint and collect_seq
bodies remain unchecked here. The local string and variant start
helpers still differ in size. No additional helper, caller, twin, runtime
or identity gate credit. Next test whether the variant start can keep
its two map and one array writer calls while the parent header stays
inlined.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc and cargo 1.95.0.
Use fresh directories from the repository root. The final driver uses
16 codegen units, ThinLTO, opt-level 3 and overflow checks. No captured
or probe executable is run.

```sh
p=research/work-items/RE-005-borrowed-liquidate-25e5fe0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/bli90e
bash "$p/build.sh" work/bli90f
python3 -B "$p/census.py" --builds work/bli90e work/bli90f | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
python3 -B "$p/register.py"
make catalogue
python3 -B -m unittest tests.test_register_census_delta
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```
