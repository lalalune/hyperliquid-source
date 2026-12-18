# RE-005 #3912 · ModifyAction in the owned tagged MessagePack writer

Action-wire, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base ac908aa9d3. Static ELF VAs throughout. No captured or
rebuilt executable runs.

## Evidence

The [two tag 12 fields](../RE-005-i3912-action-rmp-fields/operands.tsv)
are at dispatcher offset 4506. The call at 0x4d87f19 in 0x4d86d80
selects 0x51a58f0, the other in 0x4d84400 selects 0x51a5510.
Only the first destination is measured. Its .text FDE and the
compiler STT_FUNC span 695 bytes, target [0x51a58f0, 0x51a5ba7).

The load at 0x51a590c reads the optional flag at +0x50.
At 0x51a5990 the writer compares the leading ID tag with 1.
The client path takes 16 bytes at +1 to the indirect hex call
at 0x51a59bd then writes a string. The other path loads the u64
at +8 and calls write_uint at 0x51a59f8. The writer advances to
the order at +0x18 and calls 0x5179150 at 0x51a5a5f. The test
at 0x51a5a6a skips the a field for false. The business meaning
of that flag is outside this comparison.

## Implementation and comparison

Following the [lower writer experiment](../RE-005-node115-wire-low-modify/),
the [disposable Rust change](candidate.patch) uses direct order and
client variants and explicit serialization. It keeps the repository
hex routine and nested Order. It does not change the shared crate.
As a control, the existing derived OrderId in the
[trailing-stop build](../RE-005-i3912-trailing-stop-owned/) has the same
extent and differs in 22 fixed bytes beginning at +166 near the client
pointer. That control also has a separate retracement specialization.
The writer sizes printed by its shared object reader refer to that
unrelated family.

Two clean builds agree. [Unlinked](unlinked.bin) 648/695 raw,
639/639 fixed. [Placed](bodies.bin) 695/695 in the placement experiment.
All 14 decoded CFI rows agree and neither side has an LSDA.
See [offline.log](offline.log) and [comparison.json](comparison.json)
for offsets, helper masks, candidates, hashes and controls.

The linker hides the complete measured body with zeros and then FF.
Both runs predict identical targets. Apply S - P - 4 to the 14 zero
four-byte compiler placeholders. Reject each destination shift by
eight, an opcode flip and truncation by one byte.

* Two PC32 literals come from sibling RIP loads at ModifyAction
  (0x91f869) and a (0x91e544).
* The sibling's only indirect call supplies the GOTPCREL hex slot
  0x64e4d08. Its RELATIVE addend 0x2eabb50 is the known formatter
  in the lower experiment. The hex body itself remains unproven.
* Eleven PLT32 calls use compiled helper size, fixed bytes and
  available literal and table checks across FDEs at or above
  0x4d00000. Tagged struct 0x5116010, write_str 0x57cf5d0,
  write_uint 0x57cfd20, Order 0x5179150 and Marker 0x57d0b20
  each have one match in this search. Intersect the reserve matches
  with direct calls in the sibling to select 0x5963a10.

## Reproduce

At repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
GNU patch and binutils 2.42, rustc/Cargo 1.95.0. The script uses
the existing RE-010-i3912-action-serializers-rmp0814 locked shared
harness with --release --locked --offline, x86_64-unknown-linux-gnu,
ThinLTO, opt-level 3, overflow checks, save-temps and 16 codegen units.
Leave work/stop7-model free.

```sh
P=research/work-items/RE-005-i3912-modify-owned
python3 "$P/modify.py" work/order8-a --build
python3 "$P/modify.py" work/order8-b --build
python3 "$P/modify.py" work/order8-control --build --derived
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/modify.py" work/order8-a --register
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Limits

No helper or twin credit and no gate change. Nested relocations,
allocator and panic paths, data, vtables, encoded unwind and the
component denominator remain open. The borrowed writer 0x51a5510 already has a lower-body reuse
record with seven differing referents. The same change in this harness
gave 619 bytes there against 626. No second registration. Next isolate
the borrowed mode check and marker call from the reserve specialization.

## Registration

The registry uses [compiler output](unlinked.bin) and the original ELF
relocations in [comparison.json](comparison.json). The single measured function
qualifies outside relocation fields and differs in raw bytes. Predictions in [bodies.bin](bodies.bin) use other #115 addresses
and serve only as diagnostics. No gate change.
