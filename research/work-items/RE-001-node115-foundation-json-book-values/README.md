# RE-001 #3906 · JSON map values for two book markets

Foundation, vendored serde_json MapAccess. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4ddc99e94e. Which conversions do the two H160 map visitors
call through next_value_seed?

## Observations

Complete ELF VA ranges from .eh_frame. The last two columns are checked
independently using the MessagePack callers below.

| JSON caller and call | Value FDE | Wire reader | Converter | Row collector |
| --- | --- | --- | --- | --- |
| 0x3743370 + 0x12d | [0x3f48840, 0x3f4893a) | 0x403fd60 | 0x3877250 | 0x3cc39c0 |
| 0x3763f50 + 0x12d | [0x3f48940, 0x3f48a3a) | 0x4018390 | 0x3877390 | 0x3cb2d50 |

Both JSON callers reach their collector at +0x252. The MessagePack
visitors 0x372a070 and 0x3734590 respectively reach the same converter
at +0x1e0 and collector at +0x3c4. The JSON sequence helpers 0x3f5da90
and 0x3f75850 call the corresponding wire reader at +0x2fe and converter
at +0x31b. These edges distinguish copies even though both callers, both
readers and both converters each share a compiled hash within their pair.
The verifier also replays those six earlier windows and peek_error from
their pinned evidence. See [offline.log](offline.log) for the call bytes.

At +0x16 the value helper tests the cursor against length. Mask
0x100002600 selects bytes 9, 10, 13 and 32. EOF sets code 3 at +0x59,
a non-colon sets code 6 at +0xdf, both leading to 0x3ef1a90. A colon
consumes one byte with an overflow guard. The wire reader writes to
rsp+8. The overflow flag after comparing its first word against zero
distinguishes the high-bit sentinel. Only the successful path passes
the temporary to the converter. No virtual call in either value body.

## Interpretation and limits

The [earlier layout probes](../RE-001-node115-p06-l1map-readers)
left value decoding opaque. The shared converter and collector support
the [book user model](../RE-001-node115-foundation-book-user-rows)
and [120 to 88 byte conversion](../RE-001-node115-residual-book-return).
The second market follows the prior PerpDex attribution. Spot for the
other is inferred. The field aliases, exact user type and choice of
market cannot be inferred from the value body alone.

The MIT probe reuses the book-user-rows library and locked dependency
graph. It instantiates JSON reading for both market types. Two clean
builds agree on all three inspected object files. The two distinct
STT_FUNCs have one code hash. Each qualifies at 231/250 raw and
230/230 outside three PLT32, one PC32 and one GOTPCREL field (four
bytes each, addend -4). Zero raw-identical functions. [census.json](census.json)
keeps both sets of bindings and hashes. CIE matches exactly and FDE
matches except CIE displacement and start PC. Neither has an LSDA.
The verifier rejects swapping bindings, shifting one byte and flipping
bit zero at each byte, including the ten masked fields.

The overflow slot 0x64df520 resolves to 0x1681da0. Location 0x647dd08
names serde_json/src/read.rs at 570:9 versus the probe's 597:9 with a
different path length. The current build misses peek_error (207/102),
wire readers (7260/7422), converters (736/317) and sequence helpers
(1285/1332), all compiled/target lengths. Its 810-byte visitor bodies
also differ outside relocations. Earlier comparisons of these helpers
where available do not establish a single linked image. No gate change.
Next isolate the different error cleanup in the sequence pair.

## Reproduce

Run at repository root with rustc 1.95.0 (59807616e), Python 3.12.3
and pyelftools 0.33. Static only. build.sh sets overflow checks via the
manifest, ThinLTO, 16 codegen units and v0 symbols. The build does not
execute either reader or the node.

```sh
p=research/work-items/RE-001-node115-foundation-json-book-values
bash "$p/build.sh" work/test30
bash "$p/build.sh" work/repeat30
python3 -B "$p/compare.py" work/test30 work/repeat30 >work/replay30.log
cmp "$p/offline.log" work/replay30.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

To regenerate, pass --write to compare.py and --register to census.py,
then run make catalogue. No prior helper or caller gets new credit.
