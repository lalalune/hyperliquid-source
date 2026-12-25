# RE-002 #11389 #3929: ten map writers and two key collections of node #115

- Components: orderbook, risk, foundation, l1-shared; dependencies: vendored-crates (rmp-serde 1.3.0) and rust-alloc.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, exception tables and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 12 complete functions of the node (18,040 bytes, 17,125 equal without masking) equal functions that rustc 1.95.0 emits for the two harnesses
in this packet: equal length, equal bytes outside the relocation fields, equal unwind program, byte-identical exception table. None had a registered window.

| Node function | Bytes | Raw equal | Build | Compiled function |
| --- | ---: | ---: | --- | --- |
| `0x414cdb0` | 1,581 | 1,490 | books | `collect_seq` over the rows (User, BookUserState<PerpMarket>) |
| `0x4192d80` | 1,581 | 1,489 | books | the same for `BookUserState<SpotMarket>` |
| `0x4134730` | 1,589 | 1,496 | levels | `collect_seq` over the rows (Px, Level) of one book side |
| `0x418b5c0` | 1,589 | 1,496 | levels | second copy: the same compiled body, with another copy of the buffered pair writer (`0x41c09a0`, not `0x41bc230`) |
| `0x415f430` | 1,095 | 1,034 | margins-slices | `collect_seq` over the rows (u32, 64-byte margin table) |
| `0x52e8270` | 1,379 | 1,316 | margins-deque | the same rows, second copy with the pair writer's array header inlined |
| `0x4191540` | 1,264 | 1,189 | hashes | `collect_seq` over the rows (20-byte hash written as hex, `()`) |
| `0x5295670` | 1,568 | 1,490 | state-rows | the same rows as `0x4191540`, second copy with the buffer growth inlined |
| `0x52b8430` | 3,755 | 3,597 | state-rows | `collect_seq` over the rows (User, (usize, two-way kind)) |
| `0x527f000` | 1,405 | 1,343 | reads | `collect_seq` over the rows (0x28-byte read input, 0x30-byte read result): the values are written by `0x5af52c0` and `0x5af5ee0`, the precompile read input and result writers |
| `0x234ab40` | 834 | 804 | collects | `iter().take(n).map(key).collect::<Vec<&K>>()` over 0x60-byte rows |
| `0x3dd3990` | 400 | 381 | collects | `IndexMap::keys().copied().collect::<Vec<u64>>()` over 0xa0-byte buckets, key at +0x98 |

`collect_seq` is `<&mut rmp_serde::Serializer<&mut FallibleWriter> as Serializer>::collect_seq`.

## What the node code shows

- The map is a ring of pairs while it is small and a B-tree when it is large; the iterator over it has the tag 2 for the ring.
- `0x414cdb0`, `0x4192d80`, `0x4134730`, `0x418b5c0`, `0x415f430` and `0x4191540` test that tag as a 4-byte value; `0x52e8270`, `0x5295670`, `0x52b8430`, `0x527f000` and the earlier copy `0x2207b60` as an
  8-byte value. rustc emits the 4-byte test when the ring is walked through its two slices (feature `ring`) and the 8-byte test when it is walked with
  `vec_deque::Iter`.
  Which form the source of each crate uses is an inference.
- `0x4134730` probes the value for a byte sequence before it writes it. The probe calls the queue test `0x452a880` and ignores the answer. rustc
  drops such a call when it sees the body of the test, so the test lies in a module of its own here (`l/src/queue.rs`). Its use by address comes from
  `RE-002-node115-state-sequence-writers-c`, which matched the record writer `0x4495780`.
- In `0x234ab40` the B-tree step is a call. The probe reaches this with an out-of-line one-line wrapper of `btree_map::Iter::next`; the node calls a
  534-byte function, the library step itself (`0x2385d50`).

## Harnesses

- `harness/` is a copy of the state type library of `RE-002-node115-p07-book-user-states` with the two iterator forms in `l/src/l1_map.rs` and the rows of
  this packet in `l/src/wave.rs`. Build `levels` saves the whole state instead of these rows, `state-rows` both. It uses the vendored rmp-serde 1.3.0 of that packet, with its one `#[inline(always)]` line.
- `rows/` is a small independent model of the map with two binaries.
- Builds are listed in `cases.json`. Unit counts, features and the extra maps next to a target only steer inlining. They are not claims about the node.
- Every crate resolves to a directory of this repository; neither lock file has a `source` entry.

## Referenced functions

`records.json` `referents` states per symbol whether the harness compiles an equal body. Not equal, so tied to the node only by their place in the caller:
the conversion, drop and direct writer of `BookUserState`, the margin table writer (a stand-in record), its buffered pair writer, `write_uint`, the map comparison `0x3d22ce0`,
`Tuple::end`, `write_array_len` in two builds, the user element writer, `do_reserve_and_handle` of `0x52e8270` and, except for `0x513ea30`, the B-tree steps.

## Reproduce

~~~sh
p=research/work-items/RE-002-node115-dep-recovery-map-writers
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py                      # replay records.json and bodies.bin against the node
CARGO_HOME=$(mktemp -d) python3 -B $p/verify.py --rebuild --controls # rebuild with rustc 1.95.0 (HLM_TARGET sets the target directory)
python3 tools/run_tests.py --only tests/test_dep_recovery_map_writers_115.py
~~~

## Limits

- One compiled body can fit several element types: the type arguments are examples that compile to these bytes.
- Which of the two price level writers belongs to the perp book and which to the spot book is not established.
- The margin table is a record of eight words here, because the caller only passes its address.
