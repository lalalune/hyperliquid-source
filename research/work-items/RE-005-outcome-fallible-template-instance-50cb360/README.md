# RE-005 #3912 · Fallible MessagePack TemplateInstance payload at 0x50cb360

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs, end addresses exclusive. Static analysis only.
This adds a fifth member to the
[fallible outcome payload packet](../RE-005-outcome-fallible-50c0580/).

## Evidence (observed)

The .text FDE [0x50cb360, 0x50cb536) has three direct calls, at 0x52f3e58,
0x52f3e89 and 0x52f3f8d, inside the function that starts at 0x52f3d70.
It writes fixmap marker 0x82 when byte +0xb of the serializer is zero, and
otherwise calls the array-length writer 0x57ceba0 with length 2. It then
writes the keys `id` (0x91b2d9, 2 bytes) and `keywordToValue` (0x91c142,
14 bytes) through the string writer 0x57cf860. The `id` value is the string at
+0x8/+0x10. The second value goes to the newtype helper 0x52f2810 with
the name `UnvalidatedCollection` (0x935e60, 21 bytes) and the field at +0x18.
The growth paths call 0x5963650 (error 0x2600000003) and 0x5963a10, as in
the four sibling writers. 0x52f2810 is the same keywordToValue helper that
the PricedTemplateInstance writer 0x50c9870 calls.

## Implementation and comparison

[main.rs](main.rs) is the sibling packet's main.rs with one more instance,
`fallible::<TemplateInstance>`, where TemplateInstance is
`{ id: Text, keyword_to_value: UnvalidatedCollection<L1Map<Keyword, Text>> }`
(the field list of `TemplateInstance` in
src/node115-alt-trading-action-serialize/src/outcome.rs).
[build.sh](build.sh) is the sibling's build.sh, unchanged.
The four sibling payloads keep their sizes (534, 724, 734, 1063) in this build.

[offline.log](offline.log) is the full census output. The 470-byte body agrees
with #115 in 437 of 470 raw bytes and in all 430 bytes outside the ten
four-byte PC32/PLT32 fields: relocation-qualified, not raw-equal.
[census.py](census.py) reuses the sibling census: each field's destination
in #115 must be the expected helper or literal, the literals are compared with
#115 data, CFI rows are equal, neither side has an LSDA, and the body rejects
+/-1 lengths and every single-bit change. A repeat build gives the same bytes.
Controls: a plain Vec writer gives 367 bytes; `reeMap in place of L1Map gives
the same 470 bytes; inlining write_marker keeps the length but changes byte +84.

Of the called helpers only finish_grow (0x5963650) and do_reserve_and_handle
(0x5963a10) qualify in this build; the array, string and newtype helpers
differ, as in the sibling packet. No helper or caller credit. Inferred, not
proved: the nominal type names and the original compiler partition. No gate change.

## Reproduce

From the repository root on Linux x86-64 with Rust/Cargo 1.95.0, Python 3.12,
pyelftools and GNU binutils 2.42. Neither probe nor captured binary runs.

```sh
p=research/work-items/RE-005-outcome-fallible-template-instance-50cb360
(cd $p && sha256sum -c MANIFEST.sha256)
mkdir -p work
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/base72 --build --control
bash $p/build.sh work/base72 work/ti
python3 -B $p/census.py work/ti
```

Add `--write` to regenerate bodies.bin and census.json and `--register` to
register the window in research/byte-windows/fp-action-wire.json.
