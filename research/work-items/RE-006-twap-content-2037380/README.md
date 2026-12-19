# RE-006 #3915 · TWAP field dispatch in both buffered readers

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 01977902f9. Can one paired build reproduce the complete
reader, both forms of field dispatch and their links across both regions?

## Evidence

ELF virtual addresses. Each wrapper calls the indicated reader at +50.
The six-field schema has twelve spellings. The first and third wrappers
use the name TwapWireSerde at 0x5ffe06 and key array at 0x6440a88, the
others use 0x7bc409 and 0x6476a60. The conversion call through 0x64e4d00
reaches 0x3be4ba0 in all four. The compare eleven bytes after that call
starts checks 418. The error types follow the compiled instantiations.

| Error | Wrapper | Reader | Reader bytes | String key | Owned bytes witness |
|---|---|---|---:|---|---|
| MessagePack | 0x292b470 | 0x2037380 | 7095 | 0x2868b80 | 0x2844670 |
| MessagePack | 0x3c4b690 | 0x3a39b90 | 7095 | 0x3bcff30 | 0x3b9d730 |
| JSON | 0x292b300 | 0x20b9ac0 | 5416 | 0x2868c80 | 0x2846150 |
| JSON | 0x3c4b540 | 0x39d5fd0 | 5416 | 0x3bcfe30 | 0x3b9cdb0 |

The two string calls and one owned bytes call in each reader agree with
the compiled symbol references. Each string visitor spans 247 bytes.
At +3 it decrements the length, compares the unsigned result to nine
and branches above to +0xdc, tag 6. Thus both zero and eleven miss.
The length table routes one byte to +32, two to +150, five to +63,
seven to +166, nine to +194 and ten to +112. The second table maps
a, b, s, r, m, t to 0 through 5 respectively. The other fourteen
slots return 6. This extends the [upper pair observations](../RE-005-i3912-twap-fields/README.md)
to the lower pair and checks both tables against compiler output.
The owned bytes paths span 452 bytes each and free through 0x64df4a0.
Those four foundation windows are witnesses only.

## Reproduce

Run at the repository root in Linux x86-64 with GNU c++filt, rustc
1.95.0, Python 3.12, pyelftools 0.33 and Capstone 5.0.7. Static only.
Use fresh work/book-{a,b} and work/wires-{a,b} directories. build.sh
uses the locked offline RE-008-fam-a-order-decoders/wires Rust harness,
release ThinLTO with overflow checks, the existing allocator archive
build and the Book clock link adapter. No harness or capture execution.

```sh
set -eu
p=research/work-items/RE-006-twap-content-2037380
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B "$p/twap.py" work/wires-a work/wires-b >work/twap-content.log
cmp "$p/offline.log" work/twap-content.log
python3 -B -m unittest tests.test_fam_a_order_decoders_115
```

Use --generate to recreate windows.json and bodies.bin. Use --register
and make catalogue to replace the four reader rows in fam-a-order-decoders
and four string visitors in fp-orderbook, retaining the prior candidates.

## Comparison and limits

All 16 deps_content object pairs and the serde_core object pair agree.
Eight complete physical FDEs, three distinct raw bodies, 24,208 of
26,010 bytes equal before placement, zero whole raw matches. All
26,010 bytes agree after applying 496 PC32, PLT32 and GOTPCREL fields
with no masks. layout.txt records length, first operand offset and
target-derived symbol addresses in table order within each size.
Bindings are reused. Dispatch offsets in the 208-byte reader sections
use bases 0, 60, 100, 180. The 120-byte key sections use 0 and 40.
All 448 table entries including witnesses lead to instruction boundaries.
The replay rejects changes in length, every individual byte flip,
each displaced field and each corrupted table entry. offline.log
retains raw hashes, differences, call sites and placements.

The reader comparison includes CIE, FDE, LSDA, literals, formatter
references and source locations using the observed vendor path.
Key visitors have no LSDA. Other helper checks allow their own RELA
fields. The layout relies on #115. Wrapper and converter equivalence,
transitive callees, indirect callers, full data identity and an
independent final link remain open. No new extents or gate change.
Next compare the conversion error path across all four wrappers.
