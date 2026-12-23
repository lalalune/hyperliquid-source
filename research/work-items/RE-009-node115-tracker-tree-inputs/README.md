# RE-009 · #11359 · Tracker trees at slots 32, 56 and 57

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The compact reader previously lost a tracker when a nonempty map
had the tree tag. The decoder now uses the target's key and value
columns, including the 12-byte time values inside 24-byte ring records.
One allocation-claim set per tracker covers both representations and
its vector inputs. The traversal order remains the caller's order.

## Bound layouts

The [tracker traversal replay](../RE-009-node115-tracker-map-traversal/README.md)
records each iterator's node offsets. The following pairs are the key
and value widths in the tree. They exclude ring padding.

| Slot | Visitor | Iterator | Widths |
| --- | --- | --- | --- |
| 56, 57 | 0x4da0520, 0x4d9eea0 | 0x51362c0 | 8, 72 |
| 56, 57 | 0x4d9f620, 0x4d9f9e0 | 0x513cef0 | 32, 64 |
| 56, 57 | 0x4d9dbc0 | 0x51373b0 | 32, 72 |
| 56, 57 | 0x4da35e0, 0x4da0160 | 0x513b200 | 20, 72 |
| 56, 57 | 0x4da2320 | 0x5136b10 | 8, 12 |
| 32 | 0x4da1ba0 | 0x5137e70 | 0, 272 |
| 32 | 0x4d9ead0 | 0x513ab90 | 240, 64 |
| 32 | 0x4da3220 | 0x513ba50 | 32, 0 |
| 32 | 0x4da1f60 | 0x5138730 | 20, 0 |
| 32 | 0x3c67a00, 0x3c56810, 0x3c5f2f0 | 0x37c3fe0 | 24, 24 |

The final three methods are reached through mapped P fields. Their
common iterator places keys at +8 and values at +0x110. Their optional
payload tags still select distinct value streams.

## Reproduction

[offline.log](offline.log) retains the previous implementation's three
failures with the new tests, the Linux Rust results and the offline
instruction replays. The two signature trackers each exercise all 128
mixtures of the seven populated maps in their synthetic images. The
all-ring case already has an independent raw-byte and digest oracle.
The tests reject truncated nodes, reused allocations, invalid states
and repeated keys. Slot 32 checks both the encoded subtree and its root
for 22 record cases and 119 candidate cases with tree storage. The
35-record examples traverse three leaves and two separators.

The original VTG verification scripts bind a historical interpreter
digest. A direct run stopped at their pin check. The unchanged checks
passed with the exact file from Git commit
`791e0ffceea75d14b15d82e6bc19294a6ea2e659` in an isolated checkout.
[compare.py](compare.py) independently checks both interpreter identities
and repeats the same builds with the later revision. It compares every
oracle byte and the complete rebuilt records after changing only the
expected interpreter digest in memory. The source packets retain all
their original pins.

```sh
p=research/work-items/RE-009-node115-tracker-tree-inputs
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-node115-hash-signature-tracker-root/verify.py
python3 -B research/work-items/RE-009-node115-tracker-map-traversal/verify.py
python3 -B "$p/compare.py" record-root
python3 -B "$p/compare.py" p-variants
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root --test checkpoint_vote_keys
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --no-fail-fast
```

Only the exercised map projections are credited. These checks do not
establish a comparator, support for the remaining P alternatives, real
checkpoint materialization or synchronized state agreement. No captured
executable runs and no gate advances.
