# RE-001: reader of a perp dex's books from JSON, second copy: 0x3f862c0

Node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only; nothing built here is run.

| FDE | Bytes | Raw-equal | Fields | Result |
| --- | ---: | ---: | ---: | --- |
| [0x3f862c0,0x3f8659f) | 735 | 628 | 27 | equal outside the fields, every destination resolved |

## Observations

- The body equals `0x3f81d30` outside its operands. RE-001-i3914-perp-books-seed matched that one as
  `<PhantomData<Books> as DeserializeSeed>::deserialize`, with serde_json's sequence reader inlined. `driver.rs` and `build.sh` are its files.
- Other destinations than in the first copy: the vector's `visit_seq` (`0x389de90`), the drop of a book (`0x3d83020`), the drop of the
  result (`0x3f2f870`) and the table of the expected type (`0x647e338`). The build's functions for the first three equal these node
  functions outside their fields.
- Callers: `0x4090def`, in the JSON reader of the exchange (`0x40908e0`), and `0x3efd6b1`. The first copy is called by the reader of a perp dex.

## Limits

- `Books<PerpMarket>` is what the harness reads. A type of the same layout and readers would give the same code, so the element type rests on
  the equal callees. The wrapper's name is ours.
- `peek_error` (207 against 102 bytes) and the `sdallocx` stub differ from the node's; neither is credited. Unwind tables are not compared.

## Replay

    python3 -B research/work-items/RE-001-node115-alt-books-seed-3f862c0/check.py --rebuild work/<fresh>
    python3 -B -m unittest research/work-items/RE-001-node115-alt-books-seed-3f862c0/test_packet.py
