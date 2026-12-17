# RE-006 · Orderbook #3915 · Per-user cancellation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet follows both [reason-14 callers](../RE-006-i3915-book-user-sweep/README.md)
through user lookup, ordered removal and optional user cleanup.

| Sweep call | Complete FDE, end exclusive | Call at +0x22d |
| --- | --- | --- |
| 0x58f877c | 0x58f40f0..0x58f43d4 | 0x58e1f40 |
| 0x58f85ac | 0x58f46b0..0x58f4994 | 0x58e1400 |

## Observations

The negation overflow test at book+0xe8 distinguishes the 0x8000000000000000
sentinel. That arm reads root and height at +0xf0 and +0xf8, compares 20-byte
keys at node+0x3d0 via memcmp and uses a 0x58 value stride. The other arm
calls 0x57f7bd0, checks the index against length and wraps head plus index
at capacity. Its records span 0x70 bytes with the value at +0x18.
A miss returns immediately.

On a hit, 0x5913270 receives the value, book+0x80 and a flag. Each iteration
copies the user and forwards the next ID and reason to the distinct callee
in the table. The three calls to 0x51e1590 cover iteration and cleanup,
including unwinding. After exhaustion the same flag controls the call to
0x4ddf270. A present result reaches 0x5957df0.

## Inferences and limits

The model uses a sorted VecDeque or BTreeMap and projects the ID collection
as BTreeMap<u64, ()>. Iterating key/value pairs reproduced the caller. A
BTreeSet trial had the right length but differed at 86 byte positions.
The original type names and the selector's filtering policy remain unknown.
The test supplies selected IDs, checks both map forms, a wrapped hit, a miss,
ordering, forwarded arguments and repeat behavior with each flag value.
The selector, unlink and removal functions are opaque call boundaries.
The projected destructor owns only field zero. Fields at +0x20 and +0x40
and full destructor behavior remain unresolved. No helper, exception table,
linked layout or component identity credit is claimed.

## Offline replay

Run from the repository root with the pinned Rust toolchain, pyelftools and Capstone.

```sh
d=research/work-items/RE-006-i3915-book-user-cancel
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Two clean builds must agree on the unplaced compiler body and RELA.
Each 740-byte comparison has 701 equal raw bytes and 696 equal bytes outside
the eleven four-byte operands. Each operand is checked against its specific
FDE, GOT slot or unwind PLT binding. The same source body serves both FDEs.
The verifier rejects changes to each operand, two ordinary bytes, the
sibling unlink binding and a missing relocation. It checks all registry
shards before insertion and on replay. See records.json for raw differences
and destinations and offline.log for build options and results.
