# RE-002 #3929 · rayon bridge jobs in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component Foundation, credited to the dependencies `vendored-crates` and
`rust-alloc`. Question: which library functions are the repeated fork-join
bodies behind parallel iterators, and which crate versions produced them?

## Evidence

`src/main.rs` runs `bridge_producer_consumer` with producers, consumers and
results of many sizes. `src/iters.rs` reaches the same code through ordinary
parallel iterators. The rows in `src/rows.rs` only reproduce sizes, niches and
drop behaviour. Every stored function is a complete compiled function equal to
a complete `.eh_frame` function of the target outside four-byte relocation
fields.

| Crate | Functions | Bytes | Raw-equal |
|---|---:|---:|---:|
| rayon-core 1.12.1 (`join_context`, `StackJob`) | 120 | 94,115 | 85,053 |
| rayon 1.10.0 (bridge helper, collect and list folders) | 4 | 1,228 | 1,106 |
| alloc, rustc 1.95.0 (`LinkedList` drop) | 7 | 1,501 | 1,473 |
| Total | 131 | 96,844 | 87,632 |

There are 45 distinct bodies; the other 86 windows are further copies of them.

`census.py --register` adds only windows that nobody else holds. Of the 131,
41 were already registered by `dep-vendored-crates-p13.json` (commit
cc0aafe58d), so this packet registers 90 windows with 57,844 bytes.

What the relocation fields refer to is checked as follows.

- 405 data fields are compared by content. 350 of them are panic locations,
  which must have the same crate, file, line and column. The others are
  literals.
- 1,765 fields are calls or GOT loads. For 637 the target function equals the
  one this build calls. 20 callees have names without type parameters, and
  each leads to one address everywhere. The remaining destinations are
  recorded, not proved.

## crossbeam-deque is 0.8.5, not 0.8.8

With the 0.8.8 sources vendored in `src/net-utils`, 1,222-byte
`join_context` bodies match under the mask, but their panic locations do not:
the target has `deque.rs` 64:33 and 407:29, while 0.8.8 gives 87:30 and
427:29. In release 0.8.5 these positions are `(self.cap - 1)` in `Buffer::at`
and `2 * buffer.cap` in `Worker::push`; in 0.8.6 they are not. The packet
therefore carries `vendor/crossbeam-deque-0.8.5` (crates.io SHA-256
`613f8cc01fe9cf1a3eb3d7f488fd2fa8388403e97039e2f73692932e291a770d`,
MIT OR Apache-2.0). Releases before 0.8.5 were not examined.

## Limits

- Type arguments are stand-ins. A match fixes the layout of the producer,
  consumer and result, not the node code that started the job.
- No panic location from crossbeam-epoch or crossbeam-utils occurs in these
  functions, so their versions (0.9.21, 0.8.23) are not confirmed.
- Drop glue and functions of the probe crate also matched but are left out.
- Not reproduced: jobs whose closure holds a nested join (0x3717010, 0x371b460,
  0x371bd20, 0x371c310, 0x371df20, 0x37210e0), bridges with two stack arguments
  (0x35ca720, 0x35cd710, 0x35c5dd0, 0x35c5890) and the search consumer at
  0x35c6260.

## Replay

Linux x86-64, Python 3.12, rustc and cargo 1.95.0, offline. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-rayon-bridge-jobs
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 tools/run_tests.py --only tests/test_rayon_bridge_jobs_115.py
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```
