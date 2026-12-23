# RE-001 #3914: unwind and exception records of 202 l1-shared windows against compiled objects

- Component: l1-shared. Issue: #3914 (unwind and exception records of registered windows).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: a comparison of non-code records for 202 registered l1-shared code windows. No window, credit or gate change.

## Method

[ue.py](ue.py) reads the final codegen objects (`.o`) built by the recipes in [objects.json](objects.json). They are the
same objects RE-001-i3914-l1-shared-jump-table-data compares its tables against (rustc 1.95.0; the recipes are the
committed `build.sh` scripts and harnesses of the named packets). For every `STT_FUNC` symbol of an object, each
registered l1-shared node115 window of the same length whose bytes are equal outside the relocation fields of that
symbol is paired with it (one known exception: `0x1ed1180` has 2 bytes of TLS relaxation, as in the jump-table packet).
For each pair it compares, with the #115 records found through `.eh_frame`:

- the CIE: augmentation string, code and data alignment factors, return register, initial instructions;
- the CFA instructions of the FDE, trailing padding removed;
- the call-site table of the exception table (start, length, landing pad, action), its type encoding and the size of
  the action and type tables.

In an object the FDE start and the LSDA pointer are relocations against section symbols; ue.py follows them. Pointer
values (personality, LSDA, type table entries) are not compared.

## Result

| | Windows | Bytes | Exception tables | Call sites | Equal |
| --- | ---: | ---: | ---: | ---: | ---: |
| all pairs | 202 | | | | 202 of 202 |
| not in RE-001-i3914-l1-shared-unwind-rebuilt | 195 | 489,354 | 120 | 2,637 | 195 of 195 |

Objects by recipe: p02 91, p07 64, agent-seq 16, trading 11, hyperliquidity 8, std-logic 4, stream-e2 3, json-agent 3, vote 2.
Together with RE-001-i3914-l1-shared-unwind-rebuilt (31 windows), 226 distinct l1-shared windows now have their unwind
and exception records compared, all equal. [offline.log](offline.log) holds the object digests, a fresh rerun of the trading recipe with the same object digest, both runs and a
control: a landing pad changed by one and one flipped FDE byte are both reported unequal.

## Inferences and limits

- A pair means an object function with the same bytes, not necessarily the same symbol: 52 pairs are 25-byte leaf
  functions whose records are short. The pairing is by code bytes and adds no evidence for a window label.
- l1-shared windows without a pair here need the objects of their own packets.
- No program is run. The test reruns the #115 side of every record (no objects needed) and checks records.json.

## Replay

```sh
python3 research/work-items/RE-001-i3914-l1-shared-unwind-objects/ue.py
python3 research/work-items/RE-001-i3914-l1-shared-unwind-objects/ue.py OBJDIR    (OBJDIR built per objects.json)
```
