# RE-001 node #115: two map reads under the profiled lock (foundation-alt, Dec 24)

Component `foundation`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: which source gives the reader of the 64-byte snapshot traced by
[RE-012-node115-i3927-b](../RE-012-node115-i3927-b/README.md), and the caller of the collector registered by
[RE-001-node115-map-field-collect](../RE-001-node115-map-field-collect/README.md)?

## Result

| Start | Bytes | Raw equal | Work under the read lock |
|---|---:|---:|---|
| 0x4fbcb40 | 2,250 | 2,051 | clone of a 0x40-byte state holding a map of 20-byte keys to 20-byte values |
| 0x4fbe360 | 2,170 | 1,977 | four-byte field of every 20-byte key, rebuilt as a new map |

Two complete `.eh_frame` functions, 4,420 bytes. All bytes outside the recorded relocation fields are equal, each
field resolves to the address bound to its symbol in [cases.json](cases.json), and unwind programs and exception
tables are identical.

## Observations

* The lock stores the measured value and both durations in one aggregate. 0x4fbcb40 keeps the value before the
  durations and 0x4fbe360 keeps it after them. rustc pins the last field of a tuple, so neither tuple order tried
  gives both; a struct of value, wait and held time does.
* That order also needs the snapshot's largest niche to be at offset 0. The first 16 bytes are therefore an
  `Option<f64>` or a type with an equal niche. The earlier trace left these two words open.
* The snapshot clone reads the word at +0x38 before the map at +0x10, and +0x00 and +0x30 after it.
* 0x4fbe360 gives the collector an iterator over both map forms. With the tree arm first in the `match` the tree tag
  is a widened flag as in the target. Through `L1Map::iter` of `src/node115-base` the reader has 2,162 bytes. A
  ring-first `match` bound to a local also gave the target, so the source order of the arms is not established.
* The byte behind the state in the lock is at +0x38 for 0x4fbe360 and +0x40 for 0x4fbcb40. This fixes both sizes.
* The three cleanup callees of 0x4fbcb40 are the ones listed by the earlier trace: 0x4f304b0, 0x4f31950, 0x4f32140.

## Limits

* Names are stand-ins that fix size, offsets, niche and ownership. The last 24 bytes of the state read by 0x4fbe360
  and the first eight of its 16-byte values are not interpreted.
* The body of the rebuild at 0x4dbfa80 is a placeholder; the collector, clones and drop glue are bound by address only.
* The snapshot uses a written `Clone`. Its read order is established, not whether the node derives it.
* The component follows RE-001-node115-function-owners, where both are leads and not proofs.

## Reproduce

From the repository root, rustc 1.95.0. `harness/Cargo.lock` has no registry entry. `--rebuild` compiles twice, each time
with a new empty `CARGO_HOME`, and requires equal functions.

```sh
p=research/work-items/RE-001-node115-alt-dec24-profiled-map-reads
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 -m unittest tests/test_foundation_alt_dec24_profiled_map_reads_115.py
```

`offline.log` holds the output.
