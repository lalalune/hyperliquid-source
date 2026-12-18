# RE-010 #3919 · Operands of the exchange RE-002 reader windows

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Partial: 80 already registered exchange windows (336,052 B) get operands placed. No extent is added, no window changes
owner or label, and no gate changes.

## Result

Raw-equal bytes of the 80 windows go from 313,787 to 326,811 (+13,024). Nine become raw-equal from end to end:
0x1831ba0, 0x183fe40, 0x18bb8b0, 0x2fb7e40, 0x2fc67b0, 0x3041e40, 0x4809dd0, 0x4817ab0 and 0x488f670.

| Windows came from | Windows | Bytes | Raw-equal before | After |
| --- | ---: | ---: | ---: | ---: |
| RE-002-node115-serde-family-b | 30 | 128,737 | 120,688 | 125,360 |
| RE-002-node115-elf-rmp-message-readers | 21 | 72,087 | 67,555 | 70,412 |
| RE-002-node115-elf-rmp-action-readers | 11 | 62,138 | 58,103 | 60,596 |
| RE-002-node115-elf-json-struct-readers | 12 | 45,757 | 41,640 | 43,745 |
| RE-002-node115-elf-rmp-struct-readers | 6 | 27,333 | 25,801 | 26,698 |

5,800 operands: 3,372 placed and confirmed, 44 predicted and refuted (they stay masked), 2,384 without a prediction
(they stay masked, including 3 thread-local GOT slots). Rule counts are in [comparison.json](comparison.json)
(`summary.rules`, `summary.not_predicted`) and in [offline.log](offline.log).

## Method

Same method and code as [RE-010-i3919-exchange-decoder-links](../RE-010-i3919-exchange-decoder-links/README.md),
applied to other harnesses:

1. [select.py](select.py) froze, from the registry, the exchange windows whose evidence is one of the five RE-002
   packets above and that still carry relocation fields ([previous.json](previous.json)). Run once, before
   registration; afterwards those windows point at this packet.
2. [build.sh](build.sh) rebuilds the five harnesses with their own build scripts (`-C save-temps`, v0 mangling).
   All 80 archived bodies come out again with the same digest. [extract.py](extract.py) describes every relocation by
   what the compiler says it refers to ([symbols.json](symbols.json)); it never opens the target. Differences from the
   decoder-links copy: objects are searched recursively under the build root (deduplicated by content) and matched to
   the build directory of the packet each window came from.
3. [rebuild.py](rebuild.py) predicts destinations with the decoder-links rules (imports, jump tables, constant pools,
   panic Locations, data objects, link order, outside callers, unique content), then compares each prediction with
   the target. A prediction that disagrees is refuted and its operand stays masked. TLS `GOTTPOFF` fields keep the
   `gottpoff-ie-le` relaxation that the frozen window already named.

The placed values are predictions checked against #115 afterwards: the target decides which predictions are kept.
This is not a link of our own objects.

## Controls

[The test](../../../tests/test_exchange_reader_links_115.py) overwrites every operand in scope with `0x7fffffff` and
gets the same predictions, checks that a changed Location line and a changed data-object byte have no candidate,
replays comparison.json and placed.bin, and checks that the registry points at this packet. All 3,372 placed
destinations shifted by 8 bytes fail (`shift_controls`).

## What the refuted predictions show

- 16 are one callee, a `BTreeMap<_, Token>` drop in serde-family-b. The harness drops the map with its own function;
  the node calls a different one. Same pattern as the `FundingTracker` decoders in decoder-links: the reader matches,
  but the drop the node calls is not reproduced.
- 6 are one callee of the `Wei` readers in serde-family-b chosen by unique content.
- 7 are a `drop_in_place::<L1Map<User, ..>>` and 15 are serde, serde_json and rmp-serde helpers where outside callers
  chose the wrong copy among equal functions.

## Reproduce

```sh
python3 research/work-items/RE-010-i3919-exchange-reader-links/rebuild.py
python3 tools/run_tests.py --only tests/test_exchange_reader_links_115.py
sh research/work-items/RE-010-i3919-exchange-reader-links/build.sh "$(mktemp -d)"   # optional: rebuilds symbols.json
```
