# RE-001 / #3906: foundation lower half, wave 13

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), from
`base/src/production.rs`. The rebuilt function has the size of the whole FDE and equals it in all bytes outside its
operands: 1,728 bytes, 1,435 raw-equal.

| Node function | Bytes | Raw-equal | What it is |
| --- | ---: | ---: | --- |
| `0x1534810` | 1,728 | 1,435 | renames today's non-empty `error` and `warn` logs of a process |

## What the match shows

- For each of `error` and `warn` the path is `{dir}/data/log/{name}/{level}/{day}`, with the directory from the static
  configuration (`0x64f06c0`, field at +0x18) and the day from the UTC clock.
- Nothing happens if there is no such file or if its length is 0. A failure to read the length does not stop the rename.
- The new name is the first free `{path}_backup{n}`, counting from 0. The count is a saturating `u64`, and the argument
  summary lock (`0x64f01c0`) is forced before each addition.
- A successful rename prints `renamed {path} -> {new path}`; an error is dropped. The rename is called with its source
  location, 156:39.
- The two copies of the body come from `for_each` over the two names. A `for` loop with the same body is not unrolled
  (1,061 bytes), and a closure called twice stays out of line.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. Dependencies come from `src/*/vendor`.
- 12 operands, 6 in each copy, are not proven: the file test (twice), the rename and the day text, which are stand-ins,
  and chrono's `Utc::now` and `checked_add_offset`, whose vendored builds differ in size from the node's functions.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

Blank lines and the length of one variable name give the rename the node's source position. Names are inferred. No
component gate changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
