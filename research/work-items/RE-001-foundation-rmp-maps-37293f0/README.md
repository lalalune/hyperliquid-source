# RE-001 #3906 foundation — MessagePack maps for Exchange, Half and ReferenceOracle

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c63211e846. Can the missing map arms of three dispatchers
be distinguished from their sequence arms and from the spot market?
Static analysis of three complete ELF .text FDEs. Ends are exclusive.

| VA range | FDE | Caller → call site | Row | Raw | Outside fields | RELAs | LSDA bytes |
|---|---|---|---:|---:|---:|---:|---:|
| 0x37293f0..0x3729935 | 0x1202988 | 0x3366c00 → 0x3366d35 | 56 | 1302/1349 | 1301/1301 | 12 | 24 |
| 0x3729940..0x3729e2e | 0x12029dc | 0x32f0c80 → 0x32f0db5 | 136 | 1188/1262 | 1186/1186 | 19 | 64 |
| 0x372d620..0x372daeb | 0x1203068 | 0x31e31c0 → 0x31e32f5 | 72 | 1153/1227 | 1151/1151 | 19 | 64 |

## Evidence and interpretation

check.py checks two levels of calls, the parent derive descriptors
and their dynamic pointers. The three map paths use the same
`duplicate key` text at 0x79dce8. The hint comparisons agree with
floor(1 MiB / row size). The zero-count branches skip allocation at
0x372944a, 0x3729999 and 0x372d67d. See offline.log for both builds.

* Exchange calls the first dispatcher at 0x32ce3e7. Its map arm
  loads User at 0x45a0ec, calls 0x2f660a0 for the key and 0x313f840
  for the value. The key qualifies separately. The latter address
  is the EvmUserState reader in RE-002-node115-elf-rmp-struct-readers
  and the value call in RE-001-map-evm-state-378eb40. That packet's
  sequence arm and this map share conversion at 0x3cbf7f0. The model
  uses User with a defaulted g, t, b, T record and the RE-008 nested
  Time. Omitting the library append consumer yields 1348 bytes, with
  a direct growth call instead of the target's indirect call.
* Half calls the second at 0x3320697. Its map calls the numeric reader
  through 0x64e2578 to 0x33ed210 and the Level reader at 0x31aa9b0.
  The signed transparent key follows the numeric evidence in
  RE-001-node115-foundation-spot-level-map. The compiled PerpMarket
  instance has the same unlinked text as that packet's SpotMarket
  instance. Four different references distinguish the target bodies.
  Growth uses a different slot for the same function. Conversion
  and vector drop agree with the perpetual JSON reader in
  RE-001-node115-foundation-json-level-rows. The common key reader
  alone cannot establish the market.
* ReferenceOracle calls the third at 0x323ac0c. Its map passes the
  18-byte name ReferenceOracleKey and two variants at 0x372d716
  through 0x372d739. Table 0x6468a88 resolves to s then p, each
  length one, at 0x79cc47 and 0x79c5d4. The compiler's two absolute
  data relocations and both lengths agree. Conversion at 0x3cb81c0
  and the three cleanup calls agree with the sequence arm at
  0x37727e0 in RE-001-node115-foundation-stream-rows. This supports
  its MedianStreamTracker<Px> inference.

| Perpetual field | Role | Perpetual | Spot |
|---|---|---|---|
| +0x19f | value | 0x31aa9b0 | 0x30cd250 |
| +0x348 | growth slot | 0x64e6720 | 0x64e6978 |
| +0x376 | conversion | 0x3cb8970 | 0x3cb3d30 |
| +0x4dc | vector drop | 0x36d3010 | 0x36d4140 |

## Comparison and limitations

Three distinct post-ThinLTO STT_FUNCs qualify, zero fully raw, zero
unmatched in this sample. Of 3838 bytes, 3643 agree raw and 3638/3638
agree outside 50 disjoint four-byte PC32, PLT32 or GOTPCREL operands
with addend -4. bodies.bin contains only compiled text. census.json
records hashes, differing offsets, symbols, fields, target destinations,
helper results and unwind bytes. Replay checks GOT bindings, memcpy,
resume PLT, CFI and LSDA via the JSON time packet. CFI excludes the
personality, CIE delta, initial PC and LSDA address fields. The CIE
personality slot and referenced records are checked separately.
All single low-bit flips including operands, shifted windows, truncation
and extension fail the combined check. Each spot substitution passes
masking alone and fails destination validation.

The User reader, duplicate error constructor and several drops
qualify outside their own fields. Value reader extents still differ
(5562/5636, 9304/7014 and 7088/5161 compiled/target). The perpetual conversion at
0x3cb8970 qualifies at 419/462 raw after retaining a library collection
consumer. Without it a direct call replaces an indirect call and the
extent is 461 bytes. The EVM conversion remains 446/441 (447 with a
library collection consumer), including integer SIMD moves in place
of the target's floating-point moves. The oracle conversion, enum
reader and vector destructor also differ in size. Unresolved external helper bodies, recursive bindings,
data, vtables, original nominal types, link and whole-ELF identity
remain open. No additional helper, spot, sequence or gate credit.
Next isolate the extra SIMD prefixes in the EVM conversion.

## Reproduce

From the repository root on Linux x86-64. Use two empty directories,
rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and GNU binutils 2.42. build.sh uses the locked
offline stream probe for the oracle and dependencies. It reuses its
MIT Rows visitor for main.rs, with the library in rows.rs importing
the signed Price probe. Release ThinLTO, overflow checks, v0 symbols
and 16 units for the visitors. No candidate or capture executes.

```sh
p=research/work-items/RE-001-foundation-rmp-maps-37293f0
bash "$p/build.sh" work/map20a
bash "$p/build.sh" work/map20b
python3 -B "$p/check.py" work/map20a work/map20b >work/map20.log
cmp "$p/offline.log" work/map20.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Use --write on check.py for initial generation, then --register in
place of --verify on the census command. --reuse on build.sh uses
a prebuilt stream probe in that same directory.
