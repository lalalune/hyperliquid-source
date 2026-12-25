# RE-001 / #3906: foundation lower half, wave 12

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), from
`base/src/fodname.rs`. The rebuilt function has the size of the whole FDE and equals it in all bytes outside its
operands: 1,543 bytes, 1,475 raw-equal.

| Node function | Bytes | Raw-equal | What it is |
| --- | ---: | ---: | --- |
| `0x1567c10` | 1,543 | 1,475 | age of a file, or of the most recently changed entry of a directory |

RE-001-node115-fod-modification-age describes the behaviour of this function and of the file age it calls. This packet
adds source that compiles to the node's code; the two agree.

## What the match shows

- The value is an enum with two string variants. The first is passed straight to the file age (`0x1505b70`).
- For a directory the listing (`0x1501f40`, called with its source location, 29:35) returns an ordered set of paths.
  Paths without an age are skipped, the smallest age wins, and the first of equal ages is kept.
- If no path has an age, the result is that of the directory itself, including its error.
- Ages are compared through an ordered wrapper made inside the closure that drops the error:
  `file_age(f).ok().map(Secs)` followed by `min()`. Plain `f64` with `min_by` and the same ordering gives 1,527 bytes.
  The ordering is that of the sample type in waves 10 and RE-012-node115-utc-cadence-order: the usual comparison, and
  the total order when it has no answer.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. The one dependency, anyhow, comes from `src/*/vendor`.
- 4 operands are not proven: the listing and the three uses of the file age. The harness has stand-ins for these.
- The set's iterator and drop (`0x153c970`, `0x1542140`) are compiled from the toolchain's own `alloc` and equal the
  node's functions outside their operands. They are not counted here.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

Blank lines and the length of one variable name give the call the node's source position. Names are inferred. No
component gate changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
