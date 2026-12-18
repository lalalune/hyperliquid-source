# RE-001 #3929 — Book cleanup and two copied-byte BTreeSet readers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 6dd8ce53a3. Three complete snapshot-3 empty-attribution
FDEs receive dependency credit under foundation. No gate change.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.

```sh
p=research/work-items/RE-001-node115-residual-book-set
(cd "$p" && sha256sum -c MANIFEST.sha256)
root=$(mktemp -d work/book-set.XXXXXXXX)
bash "$p/build.sh" "$root"
python3 "$p/check.py" "$root"
objdump -d -Mintel --start-address=0x30332d0 --stop-address=0x3033615 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2fce8f0 --stop-address=0x2fceb24 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2fced70 --stop-address=0x2fcefa4 artifacts/node/115/hl-node
```

The MIT RE-008-fam-a-order-decoders state harness with all exercise roots
left unix_millis unresolved at link time. build.sh omits the unrelated
locus exercise in a temporary copy. The library builds offline, locked,
with four Cargo jobs. Two separate ThinLTO builds use that library with
16 codegen units, opt-level 3, checked overflow, the existing jem_abi
and the residual-perp-visitor entry probe. Only saved objects are read.
No node or probe execution. The optional --register flag writes the
comparison, raw bodies and shard entries.

## Observations and attribution

Addresses are ELF VAs with .text file offsets 0x1000 lower. The checker
decodes incoming calls inside their actual FDEs. comparison.json records
the call bytes, source symbols, target addresses, object relocations,
raw hashes, CFI and LSDA bytes for each interval.

| FDE, end exclusive | Caller | Raw equal | Equal outside relocations |
| --- | --- | ---: | ---: |
| 0x2fce8f0..0x2fceb24 | 0x328a040 at 0x328a5da | 536/564 | 532/532 |
| 0x2fced70..0x2fcefa4 | 0x32bd5d0 at 0x32bdb6a | 536/564 | 532/532 |
| 0x30332d0..0x3033615 | 0x31f1170 at 0x31f332b, 0x31f3f3d, 0x31f4145, 0x31f416f | 718/837 | 713/713 |

The first two bodies agree with serde_core BTreeSet SeqVisitor over
Copied slice bytes with rmp-serde errors. Their Location at 0x6473f88
resolves to serde_core/src/de/value.rs line 1096 column 17. They have
different insert and element conversion pairs (0x370ec10 and 0x3c04a20,
0x3709480 and 0x38d28a0). The compiled Oid instantiation is a layout
probe. The concrete keys remain open. Both reference the same cleanup
paths at 0x390d330 and 0x392e0b0. Only one source body is stored.

The third is rust-core drop_in_place called from the Book decoder
independently compared by RE-008-fam-a-order-decoders. Its specialized
calls include UserCloidTracker at 0x3d823c0 and BookUserState tree
cleanup. Both Location pairs at 0x647a820 and 0x647a910 resolve to
hashbrown 0.15.2 raw/mod.rs at 2489:9 and 169:43. Object and node
filename prefixes and lengths differ. The checker follows the relocated
pointers and checks path suffixes, lines and columns. The selected
PerpMarket symbol does not establish the exact market.

## Controls and gaps

Both builds agree on each record. All 47 four-byte fields are PC32,
PLT32 or GOTPCREL with addend -4. Each must resolve to its specified
address. The checker rejects a short body, flipped first and last bytes,
a flipped bit at every relocation, and swapping the set reference lists.
FDE lengths and CFI agree apart from CIE and address references. The
two 40-byte and one 88-byte exception tables agree. No raw-equal body.
This leaves helper bodies, transitive references, allocation behavior,
nested data, vtables, and linked unwind and relocation placement open.
Next identify each set key by comparing its U8Deserializer specialization.
