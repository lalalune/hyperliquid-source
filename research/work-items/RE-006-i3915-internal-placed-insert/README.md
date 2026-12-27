# RE-006 #3915 · The internal placed-order adapter

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. This continues the
[public adapter builds](../RE-006-node115-orderbook-placed-insert-5187640/README.md)
and the [caller study](../RE-006-i3915-callers/README.md).
Orderbook allocation. No gate change.

## Result

The complete internal function at `0x2d1ea60..0x2d1ee55` agrees with
a Rust build outside the 15 compiler relocation fields. Its 62-byte drop
helper agrees outside two fields in the same build. The original public
adapter object is unchanged. The following counts keep the unplaced
comparison separate from the target-assisted placement.

| Start | Extent | Equal raw before placement | Equal outside fields | Equal after placement |
| --- | ---: | ---: | ---: | ---: |
| 0x2d1ea60 | 1,013 | 955 | 953 / 953 | 1,013 |
| 0x5187640 | 1,144 | 1,089 | 1,084 / 1,084 | 1,144 |
| 0x5187ac0 | 1,144 | 1,087 | 1,084 / 1,084 | 1,144 |

[objects.bin](objects.bin) contains the two compiler bodies and their
respective drop helpers. The public compiler body is used twice.
[records.json](records.json) gives offsets, symbols, actual compiler fields
and unplaced unwind records. The helpers are already covered elsewhere.
[placed.bin](placed.bin) holds three separate placement results. The central
window retains its unplaced build as the prior candidate. The public rows
keep their complete prior chains, including the first partial comparisons.

## What made the internal copy match

[probe_insert.py](probe_insert.py) takes the existing MIT harness, with the
same clone, Result conversion, success-field reads, allocator and order types.
For the central copy it makes the wrapper private and substitutes
[an exported caller](caller.rs) for the driver that took the wrapper's
address. The verifier requires a direct reference from the new caller to
the private symbol. With two codegen units the wrapper omits the public
return-pointer move and tests the optional allocation for absence and zero
separately. The internal one-unit control has 1,015 bytes. Keeping the
public wrapper with two units gives 1,030 bytes. The public builds use
the original 16-unit recipe.

The central engine reads both ECX and R8D as 32-bit quantities at
`0x23f0aaa` and `0x23f0aa5`. The private harness uses an optional u32
there. It always passes None. Switching back to the wider carrier leaves
the wrapper bytes unchanged, so this comparison cannot identify the
original type. The scalar parameters are ABI stand-ins. The matching
engine itself is a stand-in as in the original probe.

## Placement witnesses

The target is read as data. Placement uses the compiled sections and
relocations, three other callers, three prepared-order entry functions,
and the ELF's dynamic linkage. The three wrapper bodies are withheld until
the comparison. Address and role choices were informed by prior #115
analysis. This is a retrospective target-assisted check. It does not
reproduce the original link layout independently.

| Wrapper call | Release witnesses in the same parent | Prepared entry call | Engine |
| --- | --- | --- | --- |
| 0x2d1e7b0 | 0x2d1e9c4, 0x2d1e9e9 | 0x23e8e90 | 0x23f0a80 |
| 0x518636a | 0x51865e2, 0x5186678 | 0x58fb1ec | 0x590da50 |
| 0x518730a | 0x5187582, 0x5187618 | 0x58feaec | 0x5905cf0 |

The other engine calls also appear in the
[exchange entry evidence](../RE-010-node115-exchange-spot-book-entry/records.json).
The two release witnesses must agree. The resulting helper body is checked
separately. The verifier resolves the unique GOT entries for the three
known allocation boundaries, the memcpy import and the jump slot of
`_Unwind_Resume`. It checks the compiler symbol, original zero field,
addend, instruction form and multiplicity before computing `S + A - P`.
The roll-up is 3,131 raw bytes and 3,121 fixed bytes before placement
across the three extents. All 170 raw differences fall inside the 180
relocation bytes. Full engine equivalence, runtime import implementations,
original crate partitions and whole-image identity remain open.

The repository parser compares each CIE, personality, CFA program and
exception table. The internal LSDA has four sites in 27 parsed bytes.
Each public LSDA has six sites in 38 parsed bytes, excluding the alignment
at the end of the 40-byte section. The drop records have no exception table.
The [log](offline.log) includes each destination and the corruption controls.

## Reproduction

Run from the repository root on Linux x86-64 with rustc 1.95.0 and Python
3.12. The probe uses no downloaded packages. Only saved post-ThinLTO
objects are inspected. Neither a probe nor a capture runs.

```sh
set -eu
p=research/work-items/RE-006-i3915-internal-placed-insert
mkdir -p work
sha256sum -c "$p/MANIFEST.sha256"
python3 -B "$p/verify.py" --rebuild --controls > work/placed-check.log
diff -u "$p/offline.log" work/placed-check.log
python3 -B tests/test_internal_placed_insert_115.py
```

Without `--rebuild`, verification replays the stored objects and recomputes
placement. Build directories under `work/` contain compiler intermediates.
