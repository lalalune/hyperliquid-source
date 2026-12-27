# RE-004 #3928 · Can the ten confirmation fields be recovered without reading them?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `8bf9867cbffe32a5f335b85e251438a00fc1a71a`. Inputs unchanged
from `3a2ab957b183a2955a8848616ff36a956d078d9c`.

The [prior relocation packet](../RE-008-i3928-staking-vote-and-link-relocations-final/README.md)
read four calls and six data fields from confirmation. This offline replay
recovers **10/10 fields, 40/40 bytes** with the entire caller excluded from
destination discovery. It uses neither the placed image nor a destination census.
The prior placed result remains 1,114/1,114. No new coverage or gate credit.

## Evidence

File offset 0xef378c identifies the FDE for ELF VAs [0x469fe90, 0x46a02ea).
[Baseline](baseline.log) decodes the 16 zero fields in the retained
[unplaced caller](../RE-001-node115-staking-link-confirm/bodies.bin).
All 1,050 other bytes match. [Replay](offline.log) reports the field offset,
predicted destination, predicted little-endian displacement and actual bytes.

* The MIT [harness](../RE-001-node115-staking-link-confirm/harness/)
  builds twice as a library with its driver allocator declaration. Both
  builds give 16 identical objects. The local caller is **1,120 bytes**
  and retains allocator shim calls. Earlier library trials without the
  driver allocator gave 1,141 bytes with local optimization and 521 with
  explicit thin LTO. None replaces the retained caller. We associate the
  ten direct relocations by order and kind, using the new symbols and
  addends with the retained field positions. This correspondence is an inference.
* Each called symbol has exactly one match at any byte start in the remaining
  .text, masking only its own four-byte ELF relocation fields listed in the log.
  VecDeque search at 0x4559130 matches 551/551 unmasked bytes and L1Map
  insert at 0x3ce1080 matches 1,269/1,269. This selects both destinations
  without using a call displacement or registry address.
* The adjacent [request](../RE-010-node115-link-request/README.md)
  allocates 43 bytes twice (0x469fc47 and 0x469fdb3). Its last two triples
  of RIP-relative vector loads give offsets 27, 16 and 0 from 0x7db443
  and 0x7db418 respectively. Predict reuse of the staking message at
  0x7db418 and contiguous placement of the 45-byte confirmation error
  immediately after the trading message at 0x7db443 + 43. Both complete
  compiled literals match there. This is a layout hypothesis specific to
  this image. The wording was already known from the node.
* Applying S + A − P gives 1,090/1,114 raw bytes equal. Six GOT fields
  (24 bytes) remain untouched here. Controls reject a shifted request
  reference, duplicate and mutated helpers, and one flip in each prediction.

## Reproduce

From repository root on macOS arm64 with rustc 1.95.0, installed Linux
x86-64 standard library, Python 3, Capstone 5.0.7 and pyelftools 0.33.
[replay.py](replay.py) contains all flags. Only temporary objects are written.
No linking, node execution, Cargo dependencies or network access.

```sh
set -eo pipefail
P=research/work-items/RE-004-i3928-compiled-469fe90-115
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$P/replay.py" baseline | diff -u "$P/baseline.log" -
python3 -B "$P/replay.py" | diff -u "$P/offline.log" -
```

The masked helper relocations, original nominal types, integrated link and
whole-ELF identity remain open. Next check whether the insert helper's own
search relocation selects the same monomorphization as confirmation.
