# RE-009 #3910 · Two plain L4 collection writers

Both Info API functions reproduce **2,362 of 2,362 bytes** after predicting
34 relocation fields. The test hides the two plain writers and the two
height writers together. The earlier [height writer study](../RE-009-i3910-statepair32/README.md)
used the plain writers as witnesses. This test uses only that study's compiler
outputs and disjoint reading helpers. It never reads the earlier placements
or predictions.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF VAs with exclusive ends. The two normalized rows in the
historical #3910 inventory had identical registry entries at local
`04e6a256c4825bea72aff46dd455b2d7c62e5247` and upstream
`179a52a43aab2940dcc59a4d27a533f2aab40afc`. Both retain their existing
`info-api` ownership. This gives no new Storage coverage.

| Plain writer | Callers | Output stride | JSON at +0x2a5 | MessagePack at +0x3ea | Equal before | Equal after |
|---|---|---:|---|---|---:|---:|
| `0x26a5100..0x26a559d` | `0x22b6490`, `0x22b7d50` | 208 | `0x2529970` | `0x221dc30` | 1,117 | 1,181 |
| `0x26a6650..0x26a6aed` | `0x22b6cd0`, `0x22b7510` | 200 | `0x258ba80` | `0x22513d0` | 1,117 | 1,181 |

## How the choices are fixed

- [The Rust probe](../RE-009-node115-abci-collection-state-writers/README.md)
  emits one 1,181-byte plain writer for 96-byte map entries, SHA-256
  `26874ad2907fb66b490c4e98340532dd1f4be5eac16e969f681c1872cb07c169`.
  Its 17 four-byte fields start zero. Two separate 80-byte-entry controls,
  `0x26a4970` and `0x26a4290`, each predict the same 15 common operands by
  exact compiler symbol within the same codegen unit. This includes the two
  literals, the GOT cells and the unwind stub. The other two calls specialize
  with the row type.
- The four [Info API producers](../RE-015-node115-info-api-identity-batch-2/README.md)
  call the writer at +0x53f, with `info_server/src/save_l4_snapshots.rs` at
  line 51, column 45. Each calls its row adapter three times. Both adapters
  read 200-byte source rows. **The output size matters.** At `0x22b6070`,
  +0x56 multiplies the count by 208 for allocation and +0x14a passes 208 for
  reserve. At `0x22b6220`, +0x97 copies 200 bytes and +0xa6 / +0xad advance
  both pointers by 200. The two callers of each writer independently agree.
- A whole-text search outside the redacted intervals finds exactly two
  complete 1,963-byte JSON candidates and two 1,424-byte
  [MessagePack candidates](../RE-002-i3929-rmp-seq-layouts/README.md)
  outside their own compiler fields. For each candidate, the independent
  [L4 probe](../RE-006-i3921-l4-snapshot-serialize/README.md) checks the book,
  side and row encoders. The book and both side paths point to the same
  sequence. Its stride multiplication and pointer step must agree. Both the
  named and positional MessagePack paths must yield the same stride.
  This leaves one candidate per format for each producer width.

| Row stride | JSON sequence | Named sequence | Positional sequence |
|---|---|---|---|
| 200 | `0x255da10` | `0x221bdb0` | `0x2249f00` |
| 208 | `0x2538070` | `0x22269f0` | `0x2206130` |

[verify.py](verify.py) predicts each operand using S + A − P and an addend
of −4. With all four bodies, FDEs and LSDAs replaced first by zeroes and
then by 0xcc, both passes yield identical evidence and [placed.bin](placed.bin).
Its SHA-256 is `4ca488ab48762f2d2bba999ac1bf37fbf751eeb1fae13e8d59273a4abaf41da5`.
Only then does the checker reopen the capture for the unmasked comparison.

The neighbors `0x26a4e10` / `0x26a55a0` and `0x26a55a0` / `0x26a6af0`
bracket the emitted frames and cleanup tables. The second interval also
accounts for the two withheld 1,752-byte functions. Both predicted 84-byte
FDEs at `0x112c8a0` and `0x112c9f0`, both 40-byte LSDAs at `0x22d520` and
`0x22d60c`, and the shared 32-byte CIE at `0x103d604` agree exactly.

All 34 individual +1 changes fail. Swapping either specialized destination
changes three bytes, swapping both changes six. The wrong map width differs
in 12 bytes outside compiler fields. [records.json](records.json) preserves
the assignments, decoded instructions, negative results and input hashes.
The visible incoming-reference scan cannot exclude computed calls. These
results do not establish the complete element types, recursive callee
placements or runtime behavior.

## Offline replay

From the repository root, run the first two commands for a static replay.
The remaining commands repeat the optional Linux build in a fresh directory.

```sh
p=research/work-items/RE-009-i3910-writers34
python3 -OB "$p/verify.py"
nice -n 17 bash research/work-items/RE-009-i3910-statepair32/build.sh work/writers34-build
python3 -OB "$p/verify.py" --rebuilt work/writers34-build
```

[The fresh build](build.log) used Rust 1.95.0 and locked offline dependencies
on one CPU of an existing Boat worker. The local scratch prefix is abbreviated.
The three ET_REL extracts and linked probe report agree byte for byte with the
compiler packet. The [Boat replay](rebuilt.log) used Python 3.12.3 and the
[local replay](offline.log) used Python 3.12.14. Both used Capstone 5.0.7 and
pyelftools 0.33. Neither the node nor the linked probes were executed.
