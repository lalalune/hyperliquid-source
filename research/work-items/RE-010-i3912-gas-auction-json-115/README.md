# RE-010 #3912 · GasAuctionChange JSON reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base eab793e6b3c. ELF virtual addresses. Static object comparisons only.

## What changed the last 24 bytes?

The [open readers packet](../RE-010-node115-action-wire-open-readers/README.md)
has a 743-byte candidate for 0x46c6460..0x46c6747 with different stores
at +552 through +576. Changing only the release optimization level of
`family_b` from 3 to 2 makes those stores agree. The original Rust source,
16 codegen units, ThinLTO and vendored libraries stay unchanged. This is
one build that reproduces the instructions. The original profile and
compilation unit boundaries remain unknown.

The compiled symbol is the derived Deserialize implementation of
GasAuctionChange over serde_json StrRead. The first two variant readers
and the unit variant helper agree outside relocation fields. At +284
the node loads `GasAuctionChangeParams` from 0x7db576. At +291 it loads
four names from 0x64928c8 in order, d, s, i, m. The call through +315
reaches 0x3fd9320. The descriptor through +602 says “newtype variant”.
These observations support a JSON enum reader with a nested parameter
struct. The separate [vote tuple writer](../RE-005-i3912-vote-gas-tuple/README.md)
supports the D and E layout. This reader alone does not establish the
meaning of the parameters.

## Comparison and limits

* One complete FDE. The [unplaced object body](body.bin) has 664/743
  bytes equal raw and 663/663 outside 20 four-byte ELF relocations. The
  CIE, resolved FDE and exception table agree. The [unwind ledger](../RE-010-i3912-action-wire-unwind-records/unwind.jsonl)
  includes the object record.
* The [placed copy](placed.bin) equals all 743 bytes. Each field uses
  the displacement to the destination read from #115, including the GOT
  slot address for GOTPCREL. The [registry](../../byte-windows/re-010-i3912-gas-auction-json-115.json)
  retains the unlinked candidate, its original masks and both hashes.
  Placement does not independently predict the destinations.
* [Object and helper records](comparison.json) and the [offline log](offline.log)
  cover all fields. Seven distinct helpers have equal code outside their
  own fields. Four have different lengths, listed below. The unwind
  resume target, a vtable and the source locations are address-only.
  The helper comparisons do not establish their downstream references.
  No gate change.

| Call field | #115 target | Compiled bytes | #115 bytes |
| --- | --- | ---: | ---: |
| +111 | 0x3ef1a90 | 207 | 102 |
| +315 | 0x3fd9320 | 2,804 | 2,551 |
| +529 | 0x3ef3450 | 207 | 71 |
| +725 | 0x46ec8e0 | 281 | 103 |

## Reproduction

Run at the repository root with rustc 1.95.0 (59807616e), LLVM 22.1.2
and Python 3. Two clean offline builds produced identical records. Use
a fresh directory for each build. The inert linker skips the final link.

```sh
p=research/work-items/RE-010-i3912-gas-auction-json-115
bash "$p/build.sh" work/gas2a
python3 -B "$p/verify.py" --build work/gas2a --controls
python3 -B "$p/verify.py" --controls
python3 -B -m unittest tests.test_i3912_gas_auction_json_115
```

Replay also rejects the original level-3 object, an altered instruction,
a truncated body, a different extent, a missing relocation, a false call
target, a changed field name, and changes in the CIE, FDE and LSDA.
