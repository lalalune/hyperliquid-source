# RE-001 / #3906: foundation lower half, wave 10

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The rebuilt
function has the size of the whole FDE and equals it in all bytes outside its operands: 1,041 bytes, 975 raw-equal.

| Node function | Bytes | Raw-equal | What it is |
| --- | ---: | ---: | --- |
| `0x1545900` | 1,041 | 975 | accumulator: adds one signed change and writes a record at most once per interval |

The harness also compiles the address reader `0x150d640`. RE-011-i3917-address-text registered that function first, so it
is neither compared nor counted here.

## What the match shows

- The accumulator keeps a count and a signed sum, both saturating. The time test is `previous + interval < now` on the
  ordered sample type of RE-012-node115-utc-cadence-order. The pair is cleared after each attempt to write, also when
  the stream is missing.
- This replaces the timer form in `src/node115-base/src/accumulator.rs` as the better-supported source shape. That file
  is not changed here.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. `harness/rustc-hex` is the unmodified `src/lib.rs` of
  rustc-hex 2.1.0 with its licences; other dependencies come from `src/*/vendor`.
- 8 operands of `0x1545900` are not: `Utc::now`, the seconds conversion, the rotation, the stream constructor and
  release, the record writer, the lazy writer and `flush_buf`. The harness only models these, so their compiled sizes
  differ. The node's destinations are registered as functions with those roles.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- The verifier now also compares operands that point inside a constant of another object (`+4` and `+8` in the maximum
  time at `0x4679d0`).

Names are inferred. No component gate changes. `offline.log` is the output of
`python3 -B verify.py --rebuild --self-test`.
