# RE-005 #3907 · Existing derive harnesses rebuilt under other codegen-unit counts

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.

Question: which uncompared record readers follow from the type definitions already on main when the number of codegen
units changes, and what do the remaining near misses say about the definitions?

## Observations

12 complete functions, 56,596 bytes, 53,018 raw-equal, from 8 compiled bodies. All bytes outside the recorded
relocated fields are equal. `windows.tsv` lists every function with its build and owner; the first-party ones are

| Record reader | Extents | Bytes each | Build |
|---|---|---:|---|
| `OrderCore`, serde_json | 0x1eb2650 (perpetual), 0x1f268b0 (spot) | 7,590 | order6 |
| `Book`, rmp_serde | 0x1adb670 (perpetual), 0x1b68ce0 (spot) | 13,855 | exch4 |
| `OutcomeTracker` sequence visitor over bytes | 0x483ae60 | 3,929 | exch6 |
| `StakingLinkTracker`, rmp_serde | 0x3352840 | 5,279 | exch6 |
| `AbstractionCounters` sequence visitor over bytes | 0x4824bc0 | 1,094 | exch4 |

The others are serde, rmp-serde, serde_json and core generics instantiated with these types; they carry a dependency
tag, and equal code does not identify their type arguments.

* The two markets' readers of one record are byte-equal outside relocated fields, and the harness has only the
  perpetual instance. RE-006-json-orders-1ebf600 and RE-006-book-orders-2f49330 fix the markets by call path.
  `census.json` keeps every operand's destination in `edges`, so the copies stay distinct.
* RE-008-fam-a-order-decoders and RE-001-node115-vendored-p05-json-access had both `OrderCore` readers two bytes
  long at one drop-flag test with 16 units. RE-001-foundation-perp-untriggered-object noticed that six units give
  7,590 bytes and checked both readers' operands, unwind records and jump tables, but registered neither.

## Two definitions corrected by the comparison

`state.patch` changes the RE-008-fam-a-order-decoders state harness in two places; the original stays as it is.

1. A missing sequenced map is `IndexMap::default()`, not `IndexMap::with_hasher(S::default())`. indexmap's `Default` goes
   through `with_capacity_and_hasher(0, ..)`. With the old spelling the 20,296-byte `OutcomeTracker` reader has the
   right length but writes two zero words at +0x458f and +0x459b in the opposite order; with the new one it is equal.
   RE-002-node115-harness-rematch-features found the same edit and registers that reader.
2. The date-time stand-in has chrono's nesting: `NaiveDateTime` is a date word next to a two-word `NaiveTime`, and its
   default is a constant. With three flat fields the 4,552-byte `AbstractionCounters` and 5,688-byte `ExchangeCounters`
   readers have the right length but six different initial stores; with the nesting they are equal.
   Main has both readers from another packet, so they are not registered here.

## Checks

`census.py --write` accepts a function only if the complete .eh_frame extent has the length of the compiled symbol, all
bytes outside relocated fields agree, every operand reaches the same kind of object with equal constants and jump
tables, the symbol names the record of `windows.tsv`, and one symbol of the build never has two destinations within
the function. `--verify` repeats the byte and operand comparison from the saved bodies and rejects extents one byte
short or long, a start one byte later, and one flipped byte at the start, middle and end of the unmasked bytes.

## Reproduce

From the repository root, rustc 1.95.0, pyelftools 0.33, binutils, patch. Static only; no captured or compiled program
is run. The three builds take about 9 minutes and 2 GB; `build.sh work/units NAME...` builds a selection.

```sh
p=research/work-items/RE-005-node115-serialization-unit-partitions
(cd $p && sha256sum -c MANIFEST.sha256)
bash $p/build.sh work/units
python3 -B $p/census.py --verify work/units | cmp - $p/offline.log
python3 tools/run_tests.py --only tests/test_serialization_unit_partitions_115.py
```

`--write work/units` regenerates bodies.bin and census.json from windows.tsv; `--register` writes the shard.

## Limits

* A unit count is a property of the harness, not a finding about the node's own partition; no single count gives
  all of these functions. Relocated fields are masked in the byte comparison and callee identity is checked only by kind.
* Harness type and field names that do not occur in the target stay stand-ins.
* Closest open readers: `BookOrders` 0x17deff0 and 0x17ef280 (6,776 bytes) come out at 6,771 with four units. The target
  tests the optional vector's capacity against its niche and against zero (+0x13ae..+0x13b6), the harness once.
  `BolePool` 0x1b1c130 and two copies come out at 16,698 against 16,670: the target branches where the harness selects
  the default bucket counter (+0x2116). No gate changes.
