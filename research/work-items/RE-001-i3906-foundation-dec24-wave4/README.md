# RE-001 / #3906: foundation lower half, wave 4

`0x2cad330` (602 bytes) of node #115 (SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) inserts into a bounded,
insertion-ordered set of 32-byte keys. The rebuilt function has the size of the whole FDE and equals it
in all 566 bytes outside 9 operands (569 bytes agree raw).

It is a fourth instance of the method matched three times in `RE-012-node115-consensus-recent-insert`,
here with `()` as the value: the entry is looked up by a copy of the key, a new key is appended to the
queue, and keys leave the front of the queue and the map while there are more than the limit.

Owner: consensus. The one direct call is at `0x2e179b7`; it passes the panic location
`node/src/consensus/mempool.rs:516:38`, one line above the location a sibling's caller passes.

The trim loop is `let Some(k) = keys.pop_front() else { break }`. The siblings' `unwrap()` form also
gives 602 bytes here, but with two stack slots exchanged (124 of 147 instructions agree). Whether the
sibling source should use the new form was not tested.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME` and no
  dependencies outside this repository. Nothing is executed or linked.
- 8 of 9 operands are proven: compiled callees equal to the node's destinations outside their own
  operands (`entry`, `remove`, the tree insert, `grow`, `expect_failed`), the panic text, and the panic
  location `base/src/l1_map/entry.rs:64:17`. Its line and column come from the packet above, which pins them.
- 1 is not: `VecDeque::insert` (`+343`) compiles to 253 bytes here, 254 at `0x24bcf80`.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

Names are inferred; the key is only known to be 32 bytes compared as its bytes. No component gate changes.
`offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
