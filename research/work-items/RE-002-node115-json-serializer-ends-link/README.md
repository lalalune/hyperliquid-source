# RE-002 · Pretty-printed JSON struct endings

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Link the 23 complete 330-byte `SerializeStruct::end` functions in the
[Wave 13 census](../RE-002-node115-rmp-serde-json-monomorph-census/)
sharing compiler body `201831e32a1ed85eb183b0351dbdb38f3c2935569a5863d688cd1336882d1981`.
The census supplies the starts and previous raw source. Check the locked
Rust 1.95.0 ThinLTO build, all six compiler relocation records per body
and every original ID. serde_json 1.0.154 is a sufficient public source
for this code. These matches alone cannot establish the vendor revision.

## Binding evidence

[windows.json](windows.json) lists each measured interval.
The replay skips all 23 throughout placement and only compares them after
fixing every operand. It checks complete FDE ranges against matching
compiler function lengths.

* Resolve memcpy via the unique dynamic GLOB_DAT slot. Reconstruct the
  libcore addition and subtraction overflow panic functions separately,
  using their distinct messages, compiler bytes and shared panic_fmt slot.
* Validate 34 RawVec reserve copies against the
  [independent collection placement](../RE-002-node115-sort-reverse-link/).
  The nearest external direct calls on either side in the candidate scan
  agree within 32 KiB in all 23 cases. Decode both from their containing
  FDE starts. This local selection picks `0x16e0cd0` once, `0x231e050`
  eight times, `0x43bd910` seven times and `0x5963a10` seven times.
* The three compiler Locations name `serde_json/src/ser.rs` lines 2032,
  1979 and 2022, column 9. In PrettyFormatter, begin_object increments
  the indent and end_object decrements it. Find each preceding external
  begin_object reference within 1 MiB, verify its LEA and following
  addition-overflow call, then select the companion end_object Location.
  The latter directly precedes begin_object in the data or is separated
  by the single end_array Location at line 1979. This selects 23 distinct
  records out of 30 in increasing code order. Location proximity and
  helper locality are tested placement hypotheses specific to this image.
* The log retains 71 external observations from 70 separate functions.
  The raw opcode scan is a candidate filter. Only selected references
  receive instruction-level checks. No witness receives new byte credit.

## Byte checks

The [comparison](linked-comparison.json) records 7,074 of 7,590 equal
bytes before resolving 69 PLT32, 23 PC32 and 46 GOTPCREL operands.
All **7,590 of 7,590 bytes** match after placement, with no masks.
The 23 CIEs and unwind instructions agree separately. None has an LSDA.
Every one-byte start shift fails. Moving one destination by eight bytes
at each of 138 sites gives 147 differing bytes. All 3,036 alternative
bindings fail with 10,841 differing bytes. Flipping the low bit at each
compiler byte either changes the comparison or invalidates a relocation.

## Offline replay

Use the existing Wave 13 lock, cached crates, Rust 1.95.0 for Linux
x86-64, Python 3.14 and Capstone 5.0.7. From the repository root run

```sh
set -e
p=research/work-items/RE-002-node115-json-serializer-ends-link
out=$(mktemp -d)
for n in 1 2; do
    CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out/$n"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records both clean builds. Neither node
nor probe was executed. Other serializers, whole-ELF identity, dependency
data, dynamic libraries and runtime behavior remain outside this result.

## Prior publication overlap

The original Wave 13 verifier rejected the placement at 0x520a2f0 as
an occupied interval. It compared the publication probe's unlinked
hash with the newly linked body. For this FDE alone, compare its
recorded source with the preserved input of the pinned placement.
The original source SHA-256 is
`201831e32a1ed85eb183b0351dbdb38f3c2935569a5863d688cd1336882d1981`.
Both results identify the same 330-byte range ending at 0x520a43a
and the same target
`af307d0d03ba0191392b992008963d98f0648d11c3aa15ddae7ad30d9d4b1047`.
The original publication and census remain intact. This interval
receives one registration.
