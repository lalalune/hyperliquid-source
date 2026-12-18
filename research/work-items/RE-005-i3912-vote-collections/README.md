# RE-005 #3912 · VoteGlobal collection keys l and x

Static Linux x86-64 node 115 study for action-wire / vendored-crates.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [initial census](../RE-005-i3912-tagged-vote-rmp/README.md) withheld
these keys because bare collections inlined loops into the entry writers.
Both target writers load a 21-byte name at 0x7d39d4 on both output paths.
It reads UnvalidatedCollection. Wrapping the two payloads in that type in
a scratch copy recovers the two out-of-line calls.

| Table index | Key | Wrapper | Entry | Borrowed | Owned |
| --- | --- | --- | --- | --- | --- |
| 10 | l | 0x472dee0 | 0x41b5390 | 0x41a3420 | 0x419d250 |
| 22 | x | 0x4725600 | 0x41b5270 | 0x419dee0 | 0x41a6360 |

The dispatcher at 0x46c3d40 uses signed table offsets from 0x7d7904.
Both arms advance the payload by eight bytes and jump to 0x46c6170
after calling the wrapper. The two entry bodies agree outside relocation
fields, so the literal and selected pair of callees matter.

## Independent builds

The original two-unit build supplies the two 320-byte wrapper sections
and reproduces the common outer tag writer. The three-unit build changes
only the scratch model payloads for l and x and compilation context.
It traces the key relocation in VoteGlobalAction to a 327-byte helper
and follows that helper's second entry call to a matching 278-byte writer.
The 327-byte helper is not registered. With two units the wrapped model
instead emitted 272-byte entries. Both builds retain the original
temporary inline restriction on rmp write_map_len and argument promotion.

The four deeper FDEs are independently compared to the existing
[set](../RE-005-i3912-asset-set-rmp/README.md) and
[vector](../RE-005-i3912-u64-vec-rmp/README.md) objects using their
registered fields. Their lengths are 658 and 850 respectively. This
three-unit build emits 1,103 and 777 bytes there. The borrowed copies
have different referents from the earlier matches. The comparisons
establish shapes and call sites only. Exact element types, a single
matching linked build and exception metadata equality remain open.
The target wrapper LSDA includes an extra leading no-handler entry.

## Replay

Run from the repository root with Rust 1.95.0, x86_64-unknown-linux-gnu
standard library and Capstone 5.0.7. No captured code runs.

```sh
p=research/work-items/RE-005-i3912-vote-collections
python3 "$p/verify.py" | cmp - "$p/offline.log"
python3 -m unittest discover -s tests -p test_vote_collections_115.py
python3 tools/byte_window_overlaps.py
```

Two complete wrappers, zero raw-equal, two relocation-qualified only,
zero unmatched. All 576 non-field bytes match out of 640 bytes, with
576 raw matches. Each single-position bit flip fails comparison or
destination validation. The already registered entries and deeper
callees add no coverage. No gate or first-party claim.
