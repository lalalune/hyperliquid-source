# RE-005 #3912 · Pretty JSON address sets at 0x50a1ba0, 0x5070f00 and 0x5092280

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Static only. No probe or capture executed.

## Evidence

Does the address-set serializer used by NetChildVaultPositionsAction
also explain two map entries and a separate field writer? In the target, the writer
at 0x53ce030 loads childVaultAddresses (19 bytes) and calls the
out-of-line sequence collector at 0x5015930 from 0x53ce0e7. In the
[MIT Action harness](../RE-010-i3912-action-serializers-rmp0814/harness/)
the corresponding derived method instead calls a single entry writer.
Its value type is BTreeSet<Address> (src/node115-alt-trading-action-serialize/src/payloads.rs).
That entry writer includes the sequence loop. Two complete FDEs match it.

| Target .text extent | Inbound call | Key | Object equal | Placed equal |
| --- | --- | --- | ---: | ---: |
| [0x5070f00, 0x50713d2) | 0x5611eb0 | broadcasters | 1155 | 1234 |
| [0x5092280, 0x5092752) | 0x5611e54, 0x56120cc, 0x593e9ff | allowed_validators, disabled_validators, hv | 1155 | 1234 |

The two entries have the same unplaced body hash as the existing
[u10 records](../RE-005-i3912-alt-serializers-u10/) 16 and 17.
Their previously masked references are resolved here without changing
either original record or taking additional extent credit.

### Field writer at [0x50a1ba0, 0x50a1fdd)

At 0x4d74756 the EpochValuesRing writer loads the key current and
calls this function from 0x4d747a9. Another call at 0x501d0ad is in
0x501ccc0. The RE-010 collector has the right extent and all 18
destinations, but differs outside relocation fields at eight offsets
(19, 22, 39, 96, 110, 117, 121, 125). In the target RDI points to
the tree and RSI to the serializer. The collector takes them in reverse
order. [field.rs](field.rs) passes the set first. To test inlining,
[field.sh](field.sh) annotates only the default collect_seq method
in a private copy of the vendored serde_core 1.0.229. This is a build
hypothesis. The original source and inlining flags remain unknown.

The new field symbol equals 1024 of 1085 object bytes and all 1085
after placement. Its direct children match outside their own fields
in the same build. These are the iterator (534 B, four relocations),
reserve (142 B, three) and the hex writer (260 B, seven).
Only this field receives new extent credit.

These are shared serde/serde_json instantiations. The keys suggest
validator state. The target caller of the separate collector supports
the action-wire link. No first-party ownership of either entry, identity
of the original set types or meaning of hv is inferred. Allocate the field
as foundation / vendored-crates, following [the scalar entries](../RE-005-node115-pretty-newtype-entry/).
No action-wire implementation credit or new collector credit.

## Implementation and comparison

[census.py](census.py) reads the STT_FUNC and relocation records left
by ThinLTO, checks the linked extent, CIE and CFI program, and requires
no LSDA. Absolute frame positions are excluded. [census.json](census.json)
contains the unplaced bytes, field offsets and referents, helper bodies,
dynamic slots, call sites and results. [bodies.bin](bodies.bin) concatenates
both placed entries followed by the field in VA order. Each pair of clean builds agrees.

With all three ranges filled with 00 and again ff, use the following witnesses.

* Recheck the [RE-010](../RE-010-alt-action-serializers/) collector object
  at 0x5015930 and 0x5062510 outside its 18 relocations. Require equal
  destination vectors. The shared loop calls the tree iterator at
  0x5138730 three times, memcpy via 0x64df508 twice and the hex writer
  at 0x4e1c140 once. The entry adds one reserve site for nine total.
* The scalar entry at 0x506b0f0 supplies serialize_key, the unreachable
  message and Location, and the panic GOT slot. It agrees with the action
  on the key helper and with the collectors on memcpy and reserve.
  Check the serde_json/src/ser.rs locations 664:42, 1979:9, 1989:9,
  dynamic RELATIVE addends and memcpy GLOB_DAT (symbol 7).
* For each zero four-byte field of type PC32, PLT32 or GOTPCREL,
  addend -4, write destination minus field VA minus four.
  The mapping of field order to witnesses is empirical. It does not
  establish a general linker model.

All 23 destinations agree across instances. One symbol, two separate
placements, 2468/2468 bytes equal, zero masks after placement. No
normalized-only or unmatched entry in this pair. [offline.log](offline.log)
includes wrong-destination, endpoint, swapped-copy and length controls.

In the unmodified entry build, serialize_key at 0x510d230 (520 B) and the hex writer (260 B)
agree outside their relocations. Iterator and reserve remain unequal in
this build, 502 vs 534 and 127 vs 142 bytes respectively. Full helper
closure, panic implementations, other data, vtables, unwind layout and
component denominator remain open. No gate change. Next resolve the four references in the field build’s iterator.

## Reproduce

From repository root at bb53a6b339475ec9dd89730c99fc68db864483fe
plus this packet. Linux x86-64, rustc and cargo 1.95.0, GNU binutils
2.42, Python 3.12. Use fresh build directories. The harness lockfile and
release profile are unchanged. [build.sh](build.sh) uses
13 codegen units for dependencies and 10 for the indented binary.

```sh
d=research/work-items/RE-005-address-set-5070f00
bash "$d/build.sh" work/in9a
bash "$d/build.sh" work/in9b
bash "$d/field.sh" work/field9a
bash "$d/field.sh" work/field9b
python3 -B "$d/census.py" --builds work/in9a work/in9b work/field9a work/field9b
python3 -B "$d/census.py"
readelf -rW artifacts/node/115/hl-node | grep -Ei '^0+(64a1e(58|88|b8)|64df(508|520|730|848)) '
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Append `--write --register` to the four-build comparison to regenerate
and register via register_census_delta and byte_windows_io in
dep-vendored-crates-06.json. Then run make catalogue.
