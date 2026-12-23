# RE-001 #3929 · JSON and MessagePack list writers of the info replies

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation allocation.
Static comparison only.

Two probe crates use serde 1.0.229, serde_json 1.0.154 and rmp-serde 1.3.0. The first writes
maps and lists of indices, addresses and decimal amounts. The second writes small records
through every container of the
[pair24 harness](../RE-009-i3923-foundation-l1map-pair24-json-115/).

## Observations

<!-- table -->
14 whole FDEs, 17,951 bytes. All 17,031 bytes outside 230 four-byte
relocation fields are equal and 17,166 are raw equal. 14 unwind records are
equal.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x25637a0 | 1,763 | `compact JSON array of (address, inner L1Map) pairs of an L1Map, collect_seq` | split | equal |
| 0x2eac9e0 | 2,673 | `compact JSON array of (index, decimal amount) pairs of an L1Map, collect_seq` | joined | equal |
| 0x2eae410 | 2,698 | `compact JSON array of (index, 48-byte struct) pairs of an L1Map, collect_seq` | joined | equal |
| 0x2eb3470 | 2,974 | `compact JSON array of (coin name, decimal amount) pairs of an L1Map, collect_seq` | joined | equal |
| 0x2ebc2b0 | 1,180 | `compact JSON map entry holding a list of (address, decimal amount) pairs, serialize_entry` | joined | equal |
| 0x2ebf2e0 | 1,073 | `compact JSON map entry holding a list of (index, decimal amount) pairs, serialize_entry` | joined | equal |
| 0x2ec0090 | 470 | `compact JSON map entry holding an optional index, serialize_entry` | joined | equal |
| 0x2ec4350 | 633 | `compact JSON map entry holding a list of indices, serialize_entry` | joined | equal |
| 0x2ec5f70 | 1,277 | `compact JSON map entry holding a BTreeSet of indices, serialize_entry` | joined | equal |
| 0x419ad60 | 960 | `rmp_serde Serializer::serialize_newtype_struct of a list of 20-byte addresses as hexadecimal text` | records4 | equal |
| 0x41a48b0 | 960 | `rmp_serde Serializer::serialize_newtype_struct of a list of 20-byte addresses as hexadecimal text` | records4 | equal |
| 0x41b1080 | 530 | `MessagePack map entry holding an optional unsigned integer, serialize_entry` | records4 | equal |
| 0x50830b0 | 358 | `indented JSON map entry holding an L1Map of 41-byte pairs, serialize_entry` | split | equal |
| 0x5afebd0 | 402 | `indented JSON struct {destination, usd}, Serialize` | records3 | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides. A called function is marked "equal compiled body" when the same build's
body of that symbol equals the FDE at the called address outside its fields. Those
marked "other function" are listed with symbol, address and size only.

The eight writers from 0x2eac9e0 to 0x2ec5f70 use the string escaper 0x2ecabd0, the integer
writer 0x2ee1ee0 or the amount writer 0x2edf980. An amount is a quoted decimal text.

* 0x2eac9e0, 0x2eae410 and 0x2eb3470 write a ring (tag 2) or a B-tree as an array of pairs. The
  pairs are 16, 56 and 32 bytes. Values start at 8, 8 and 24.
* 0x2ebf2e0 writes 16-byte rows, 0x2ebc2b0 32-byte rows with a 20-byte address at 0 and the
  amount at 24.
* 0x25637a0 writes 56-byte pairs of a 20-byte address and a second map at 24. It calls the
  B-tree step 0x2385b20 instead of containing it.
* 0x50830b0 is called with the key `user_to_staking_link2`. Its pairs are 41 bytes: a 20-byte
  address and a 21-byte link.
* 0x5afebd0 names `destination` and `usd`.

## What decides the code

* Index and coin name are derived newtypes of the binary. With plain `u64` and `String` keys the
  same writers have 2,710 and 3,008 bytes and 0x2ebf2e0 has 1,070. A newtype in the library
  keeps its own `serialize` out of line.
* The integer writer stays a function of its own because a map key uses it too. The escaper
  does because of a value that is written through `Display`.
* The B-tree step is copied into the writer when both map iterators are in one module, and
  called when each has a module of its own (feature `joined` of the probe). The link-time
  import limit shrinks with every call level. This says how many levels the build needs, not how
  the node's modules are arranged.

## Inferences and limits

Type and crate names of the probes are stand-ins, apart from the literal keys above. The amount
text, the 48-byte value of 0x2eae410 and the 21-byte value of 0x50830b0 are models of their size
and calls. The codegen-unit counts in [build.sh](build.sh) are probe choices.
Operand addresses are read from #115. No link was attempted. No gate change.

Not reproduced: 0x2588530 (1,898 bytes), a compact array of (text, kind) pairs with the kinds
`dateTime`, `date`, `string`, `shortString`, `hlPerp`, `uInt` and `uDecimal`. It loads the kind
before it writes the pair and contains the kind's writer. The probe gave 1,607 bytes with
that writer out of line.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, cached locked crates.

    p=research/work-items/RE-001-node115-list-writers
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/list-writers.XXXXXXXX)
    for d in a b; do bash "$p/build.sh" "$w/$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B tools/byte_window_overlaps.py

Initial capture adds `--write`, then `--register`, then `make catalogue`.

Controls inside [census.py](census.py): flipping a bit of any byte outside the
fields fails the comparison, flipping one inside a field moves the operand, and
an FDE range shortened by one byte fails. A constant, location line, jump table
entry, import name or `_Unwind_Resume` address that differs is an error.
