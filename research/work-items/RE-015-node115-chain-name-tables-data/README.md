# RE-015 node 115: Chain Debug name tables read by the constants Debug windows (matches; data only)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: constants (issue 3909, identity gate, data closure). The node is read, never executed.
No byte window is registered: the three code readers are already registered windows
(RE-015-node115-chain-debug-564d360, RE-008-node115-chainname-debug-forwarders) and are not re-credited here.
Those packets compared the table *names*; this packet compares the table *bytes and relocation records*.

## Question

Each derived `Debug` of the Chain name enum (`Local`, `Sandbox`, `Testnet`, `Mainnet`) loads a length table and a
`&str` pointer table. Do the bytes and `.rela.dyn` records of those tables equal what rustc 1.95.0 emits for the same
derive?

## Method

- Harness: the RE-008 harness (`bin two`, rustc 1.95.0, `--emit-relocs`). verify.py finds the harness
  `<ChainName as Debug>::fmt` by symbol and the node functions by their registered FDE extents, then takes each
  table from the two RIP-relative `lea` operands of the code (length table first, pointer table second). It never
  searches for table contents.
- Per copy it compares the 32 length-table bytes raw, the 32 pointer-table file bytes raw, the relocation type of each
  of the 4 pointer slots and the text each slot points to (length from the length table), and the section of each table.
- xrefs.py lists every RIP-relative `lea` in `.text` that addresses each table, to establish who reads it.

## Observed (offline.log, records.json)

| Reader (registered) | Length table | Pointer table | length bytes raw | pointer file bytes raw | slots: RELATIVE + same text |
| --- | --- | --- | ---: | ---: | ---: |
| `0x564d360` | `0x458700` .rodata | `0x64ab968` .data.rel.ro | 32/32 | 32/32 | 4/4 |
| `0x57d15b0` | `0x458700` .rodata | `0x64b1120` .data.rel.ro | 32/32 | 32/32 | 4/4 |
| `0x14c2880` | `0x458700` .rodata | `0x63fa528` .data.rel.ro | 32/32 | 32/32 | 4/4 |

- Harness: length table in `.rodata` = 5, 7, 7, 7 (u64); pointer table in `.data.rel.ro`, file bytes all zero, four
  `R_X86_64_RELATIVE` records to `Local`, `Sandbox`, `Testnet`, `Mainnet`. All three node copies are the same.
- Readers (xrefs.py): each of `0x64ab968`, `0x64b1120`, `0x63fa528` is addressed by exactly one `lea`, inside its
  registered constants Debug window. `0x458700` is shared: 44 sites, the three constants windows plus 41 others.
- Compared here: 32 shared length bytes + 3 x 32 pointer-table bytes = 128 bytes, 12 relocation records.

## Inferred

- The length table is merged across CGUs (one copy, 44 readers), while the pointer tables are per CGU because they
  need relocations and live in `.data.rel.ro`. This fits rustc/LLVM switch-to-lookup output for the derive.
- `0x6479890` (1 reader, `0x3bc9b20`) and `0x648e198` (40 readers, `0x43ce420`..`0x4503770`) hold the same four
  pointers but are read by action-wire EIP-712 struct-hash functions that inline the Chain name lookup. They belong to
  the component of those readers and are not compared or credited here.

## Not covered

- Absolute placement of the tables and of the pointed-to strings (only texts are compared).
- `0x6479890` and `0x648e198` (see above).

## Reproduce

```sh
python3 research/work-items/RE-015-node115-chain-name-tables-data/xrefs.py
python3 research/work-items/RE-015-node115-chain-name-tables-data/verify.py
python3 research/work-items/RE-015-node115-chain-name-tables-data/verify.py --rebuild
python3 -m unittest tests.test_constants_chain_name_tables_115 -v
(cd research/work-items/RE-015-node115-chain-name-tables-data && sha256sum -c MANIFEST.sha256)
```
