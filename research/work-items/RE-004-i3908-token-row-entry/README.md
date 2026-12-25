# RE-004 #3908: token row of a sorted map, built on first use (0x2421210)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDE `0x2421210..0x24214cd` be rebuilt from independent Rust? No gate changes.

## Result

One first-party FDE, 701 B, no difference outside relocation fields (656 B raw-equal). All 12 relocation fields
refer to the expected destination. The compiled 256-entry table of powers of ten and the message text equal the
node's.

## Observed

- Arguments: a map entry (by pointer), a pointer to the token index, spot metadata. The result is a pointer to the row.
- An occupied entry returns its row. The map is a deque of 0x88-byte pairs or a B-tree with 0x80-byte values.
- For a vacant entry a row is built: the token name from `0x421b2e0`, and a word that is 1 when the class from
  `0x3c07600` is 0 and 0 otherwise, followed by the token index.
- Two floats are 0 divided by the power of ten for the token's byte `+0x49`. The table at `0x7cab68` comes from
  repeated multiplication (entry 30 is 9.999999999999999e29). A word and four 16-byte options are zero or empty.
- An unknown token panics at `l1/src/spot_meta.rs:119:33`, after both calls. The name is then freed.
- The node names the map's source: the "Out of bounds access" check is at `base/src/l1_map/entry.rs:64:17`.
- All four direct calls come from `0x296a390` (11,270 B, not rebuilt).

## Source shape

Matching on the entry directly gives the node's order of loads; `or_insert_with` with a closure reads the token
index two instructions too early. The row is a plain Rust struct declared as name, id, two floats, count, options:
the stores follow the declaration while the layout puts the 16-byte fields first.

## Inferred or unknown

Names are inferences, and so is what the row is for. [l1_map.rs](harness/l1_map.rs) is an unchanged copy of
`src/node115-base/src/l1_map.rs`; its panic therefore sits in another file and line than the node's, which is
checked only on the node's side. The two callees are boundaries with stand-in bodies. jemalloc is only declared,
so the comparison build stops before linking.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-token-row-entry/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-token-row-entry/census.py --verify
python3 -m unittest tests.test_assets_i3908_token_row_entry_115
```

[offline.log](offline.log) is the replay output. The harness has no dependencies and no lockfile. The test flips
one bit outside and inside the relocation fields as negative controls. The captured node was only read, never
executed. MIT.
