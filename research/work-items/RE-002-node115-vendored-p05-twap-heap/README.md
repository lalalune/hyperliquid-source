# RE-002 #11389 · JSON reader of the TWAP heap, 0x1e2ebc0

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing captured is run.

## Result

The complete FDE `[0x1e2ebc0, 0x1e2eef6)` (822 B) is serde_json 1.0.154
`(&mut Deserializer<StrRead>)::deserialize_seq` for the `BinaryHeap` visitor of
`BinaryHeap<Reverse<TwapHeapKey>>`. [replay.py](replay.py) matches it outside its relocation fields:
718 bytes outside relocations, all equal; 721 raw-equal before placement ([offline.log](offline.log), two builds).
Its element reader resolves to 0x1f62ed0, the `TwapHeapKey` reader that
[RE-002-node115-elf-json-struct-readers](../RE-002-node115-elf-json-struct-readers/README.md) matched, and its push
to 0x24b96e0, the minimum-heap insertion of [RE-004-node115-heap-push](../RE-004-node115-heap-push/README.md).
Registered as `orderbook`, dependency `vendored-crates`, in `research/byte-windows/vendored-p05-twap-heap.json`.

## Method

The harness is RE-002-node115-elf-json-struct-readers copied, built only in its first mode, with two changes:

1. `DateTime`, `Time`, `New`, `Hash` and `TwapHeapKey` derive `PartialEq, Eq, PartialOrd, Ord` (field order),
   the order that the heap-push packet observed: time, then user, then twap id.
2. A struct `twap_heap::TwapHeap { h: BinaryHeap<Reverse<TwapHeapKey>> }` read with `serde_json::from_str`.

## Observations

- #115 calls 0x1e2ebc0 from 0x1f14f70 and 0x1f7ae10 (twice each), the JSON readers of `TwapTracker`
  (owner table: `proved`, `TwapTracker`). The owner table lists 0x1e2ebc0 itself as `crate:serde_json`.
- 15 distinct called functions, each with one #115 target.

## Assumptions and limits

`Time`, `New<Hash<20>>` are the stand-ins of the earlier packet (layout of chrono's NaiveDateTime and a 20-byte
address); the derived order on them is what the heap-push model shows, not a recovered source. Relocation operands
are read from #115 and checked; nothing is linked. Only 0x1e2ebc0 is credited; other functions of this build get no
credit here. LSDAs are not compared. No gate change.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-vendored-p05-twap-heap
for d in work/p05-th-a work/p05-th-b; do bash "$p/build.sh" "$d"; done
python3 -B "$p/replay.py" work/p05-th-a work/p05-th-b
python3 -B "$p/register.py"
python3 -B -m unittest -v tests/test_vendored_p05_twap_heap_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
