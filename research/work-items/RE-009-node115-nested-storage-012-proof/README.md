# RE-009 #3910 · Numeric map keys in the #115 EvmTxs reader

Worker nested-storage-012, base `9ec5f780ecdb112366fdb99e1096568d990782c7`.
Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and scope

Which lookup word does a positive fixint **map key** select in a pinned
transaction record? The [child](../../../src/node115-db/archive-block/Cargo.toml)
enables [index.rs](../../../src/node115-db/archive-block/index.rs) through
`archive-index` and `native`. ArchiveIndex::transaction selects the Rpc
shard's EvmTxs table via self.txs.read. Table::lookup deserializes the
pinned slice as EvmTxLookup. The [earlier probe](../RE-009-node115-archive-index-read/)
forced code generation and used empty archives. The evidence here follows
the captured reader's call, independent of that build adapter.
[Prior analysis](../RE-009-node115-archive-index/) located the named fields
and value calls. Numeric map key dispatch is separate from sequence order.

## Observations

* The depth-32 reader at 0x2698909 calls 0x1a17fb0 with result at
  rsp+0x58. For a nonempty fixmap, 0x1a180db loads r15 via the RELATIVE
  relocation at 0x64e3658. The key call at 0x1a181bd therefore reaches
  0x4c214e0 with dl zero and cl holding the positive fixint k.
* At 0x4c2153d the comparison and subtraction compute 2 minus (k == 1).
  The zero test and conditional move at 0x4c2168b override that with zero
  for k == 0. The helper writes the selector at +1 with tag 9.
  The caller tests this byte at 0x1a181d5 and 0x1a181e0.

| k | Duplicate branch target | Value call | Presence / local (hex) | Result offset |
|---|---|---|---|---|
| 0 | 0x1a19384 | 0x1a1893a | 88 / a0 | +0x08 |
| 1 | 0x1a1936a | 0x1a188e9 | 80 / 90 | +0x10 |
| 2 through 127 | — | 0x1a18107 to 0x19ccaf0 | neither | — |

Both selected calls resolve through 0x64e2580 to 0x348e980. For positive
fixint values 0x348ea86 zero-extends cl into the payload word.
On loop completion both presence tests must pass for the traced success
path. At 0x1a18ed1 the two words enter the tagged temporary at +0xb0
and +0xb8. The stores at 0x1a19352 and 0x1a19356 return them together.
The reader takes the 16 bytes at rsp+0x60 on tag 9 and returns them
at +8 after setting its own discriminant to 1.

## Inference and limits

Using the [receipt consumer](../RE-011-evm-receipt-selection-115/) to name
the words, map bytes `82 01 07 00 2a` predict block_number 42 and index 7
even with index first. Larger positive fixint keys route to the inferred
ignored-value helper, whose success is conditional on its value.
This is a static prediction for sufficient input, available depth and
successful calls. No claim about writer preference, other integer encodings,
all unknown values, or runtime behavior. Next check signed marker dispatch.
All five FDEs already appear in the catalogue. The new result is the
caller-specific binding across those windows. No new membership, byte
comparison, normalization mask, implementation or gate change.

## Evidence

Change types: non-ui

Test results: An initial make verify timed out at verify_packets.py. Retried separately.
Doctor reported analysis ready and exact rebuild unavailable. No build required.

Proof of change: Replay from the repository root. The verifier reads actual
.eh_frame records, resolves both RELATIVE slots, walks selected direct CFG
edges and checks decoded operands. It checks each mutation after authenticating
the file, changing only in-memory copies of the comparison and output store.

Runtime logs: [offline.log](offline.log) contains tool versions, FDE hashes,
paths and two rejected corruptions. No target execution.

```sh
P=research/work-items/RE-009-node115-nested-storage-012-proof
python3 "$P/verify.py" >work/replay012.log
diff -u "$P/offline.log" work/replay012.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
