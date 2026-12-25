# RE-001 #3914 · The hash each L1 transaction gets: 0x421dc00

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Question: what does the function that 126 direct call sites
use to build a 32-byte event id compute? RE-010-node115-vault-create-ledger-event had
left it as an opaque call.

## Result

| FDE | Bytes | Raw equal | Relocated | Outside fields | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| [0x421dc00,0x421e171) | 1,393 | 1,350 | 44 | 1,349/1,349 | matched |

[harness](harness/) is Rust, rustc 1.95.0, opt-level 3, overflow checks, ThinLTO,
default codegen units. [check.py](check.py) compares the complete FDE and requires each
of the 11 relocated fields to reach the expected function or import, through the GOT
where the field is a GOT slot. Changing one unmasked byte must fail.
[offline.log](offline.log) has two builds with identical bodies.

The callees are registered elsewhere and are not credited here. In this build the ABI
encoder 0x44e6af0 and `Keccak::update` / `finalize` (0x5cda910, 0x5cdad40) are equal
outside their fields. **Not equal:** the MessagePack hash 0x38d3100, 514 B here against
517 B; RE-001-i3914-utils-rmp-hash matches that body. For its field only the name and
address are checked here.

## Observations

* Arguments: result, a chain byte, three u64 values by value. The first is compared with
  the thresholds below, so it orders transactions like a block height.
* The base hash depends on the chain byte and the first value:

| Chain byte | First value | Base hash |
| --- | --- | --- |
| 0, 1 | any | fast hash |
| 2 | below 234,200,000 | keccak256 of the ABI encoding of the three values |
| 2 | 234,200,000 to 419,854,900 | keccak256 of their MessagePack encoding |
| 2 | above 419,854,900 | fast hash |
| above 2 | up to 221,740,000 | keccak256 of the ABI encoding |
| above 2 | 221,740,001 to 706,113,000 | keccak256 of the MessagePack encoding |
| above 2 | above 706,113,000 | fast hash |

* The fast hash is not cryptographic. It is four rustc-hash 2 values over the three
  numbers with initial states 8, 88, 888 and 8888, each written big-endian.
* From byte 10 on, the hash is then overwritten with the three values. Each is a length
  byte followed by the big-endian digits without leading zeros. The third is left out if
  it does not fit in the 32 bytes. The first two always fit.
* MessagePack: 0x41d4eb0, below 0x38d3100, writes an array of length 3 and three u64.
* Call sites: 118 of 126 pass zero as the third value and 6 pass a u64 read from offset
  0x58 of an object. The first two are read from offsets 0x28 and 8 of a context.

## Inferences

* Names are ours. Height, index and sub-index fit the thresholds and the call sites.
  Chain names fit the two sets of thresholds; the binary does not name them here.
* rustc-hash before 2.1.1: the final rotation is 20 bits. Later 2.x releases rotate by 26.
* Writing the digits needs a helper that returns the rest of the slice and an indexed
  loop. An iterator form (`take_while`, `position`) gives 1,199 B in place of 1,393.
* The two threshold tests are separate matches, and only the chain 2 arm of the first one
  leaves early. Other spellings of the same tests change one comparison or the block order.
* tiny-keccak needs its default codegen units; with 3 the two hasher calls differ.

## Unknowns

Real type and method names, what the third value counts, why the hashes were replaced
above the last thresholds, and unwind data, which is not compared.

## Replay

From the repository root, with fresh directories. Static comparison only; no built
program or node is run. Needs Python 3.12 and pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-l1-tx-hash-421dc00/check.py
python3 -B research/work-items/RE-001-l1-tx-hash-421dc00/check.py --rebuild work/tx-hash
```
