# RE-009 · #11359 · Recover validator vote keys and nested member collections

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slot 39 (+0x4058) is the validator L1 **vote** tracker. Its four
children at 0x35c41c0 are the +32 pair (second word first), +0 map,
+64 byte and +48 pair with a unit child. The test still checks a
specific missing position in the report, now 31 (hyper_evm).

The map visitor 0x3c54dc0 uses 304-byte ring records, 176-byte keys
and 128-byte values. In 0x459d000 the comparison threshold is 2^63+12.
Above that threshold the dispatch index is the stored word minus
(2^63+13). Lower words take variant 5. The signed jump table is at
0x7d3ec0. Tags contribute qwords at child 15 in visit order.

| index | payload children | source offsets in key |
| ---: | --- | --- |
| 0 | 0 | length-prefixed bytes at 8 |
| 1 | 1,2 | address at 9 and byte at 8 |
| 2 | 3,4 | length-prefixed bytes at 8 and address at 32 |
| 3 | 5,6 | length-prefixed bytes at 8 and byte at 32 |
| 4 | 7,8 | length-prefixed bytes at 8 and byte at 32 |
| 5 | 9 | unsupported nested enum at 0x43d10f0 |
| 6 | 10–14 | qword at 8 and addresses at 16,36,56,76 |

Value visitor 0x37bd880 stages time +112, record +0, byte +124, and
balances +72. The record uses a string, two double bit patterns plus
unit, and the +24 collection. Its 40-byte elements carry the enum at
+32 (zero visits a unit before the tag, one only the tag) and a
collection of 64-byte pairs. Both these levels have zero-sized keys.
Each pair contains two collections of 20-byte address keys with unit
values. Balances separately use 32-byte rows with 20-byte keys and
quantities at +24, then a double at +104 in the parent value.

The test reconstructs the complete sparse stream tree for all six
supported alternatives in a wrapped map. It includes both nested enum
tags, a wrapped address collection, eleven allocation truncations, the
fallback and invalid tags. The reader admits only UTF-8 for the byte
vectors passed to 0x141a8c0. Unresolved variant 5 and nonempty map
tree arms remain unavailable. No ordering comparator is inferred.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-validator-l1-vote-tracker
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
