# RE-002 #3929 · rayon-core fork-join jobs in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation. Credit is `vendored-crates`, or
`rust-std` for functions of std. Question: which captures and results do the
repeated rayon job functions have?

## Evidence

At ELF VA 0x3716bf0 (571 bytes, 19 copies) the code takes a closure of 13
words from a job, checks the worker thread-local, calls the closure body,
stores a 48-byte result after a tag and sets a latch. This is
`StackJob::execute` around `join_context`. At 0x3b84d00 the matching worker
closure splits the 13 words into 7 for side B and 6 for side A, and each side
returns 24 bytes. Its cleanup at 0x4591b90 frees 40-byte nodes that hold a
vector of 32-byte elements, which fits `LinkedList<Vec<T>>`.

`src/main.rs` is an independent recursive splitter over rayon-core. It has
inputs and shared captures of several sizes and 21 result types. rayon
itself is not used. It is one binary crate with the allocator adapter of the
BTreeMap census.

| Crate | Kind | FDEs | Extent | Raw-equal |
|---|---|---:|---:|---:|
| rayon-core 1.12.1 | methods | 102 | 43,317 | 37,916 |
| rayon-core 1.12.1 | drop glue for jobs and results | 54 | 10,464 | 9,448 |
| crossbeam-epoch 0.9.21 | drop glue | 3 | 171 | 135 |
| crossbeam-deque 0.8.8 | drop glue | 1 | 89 | 73 |
| std, rustc 1.95.0 | generic functions | 46 | 16,244 | 13,963 |
| Total | | 206 | 70,285 | 61,535 |

The 206 complete FDEs come from 33 compiled shapes. Codegen-unit counts of
16, 1, 2 and 3 supply 131, 14, 30 and 31 of them. Most std rows are
`LocalKey::with` with a rayon-core closure inlined; their symbol belongs to
std. All differences lie in four-byte relocation fields and in 91
initial-exec thread-local loads. The linker rewrites those loads to
immediates, and the comparison checks that rewrite exactly under the name
`gottpoff-ie-le`. No destination is claimed. Ten matches whose symbols
belong to the probe or to plain sysroot glue were rejected. No matched
function refers to a first-party panic Location.

Inferences: the closures and results are stand-ins. A match fixes their size
and layout, not the node code that forks. Versions are those vendored under
`src/net-utils`; a match does not show that the target used the same
version. Crates are MIT OR Apache-2.0. The allocator adapter is MIT.

## Replay

Linux x86-64, Python 3.12.3, rustc and cargo 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-join
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_deps_wave_join_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean build sets to select identical records.
It excludes rows registered by other packets, so later registrations can
shrink its output. Build results are in [offline.log](offline.log).

Open: relocation destinations, and the worker closure itself. 0x3b84d00
(1,222 bytes, 19 copies) passes `injected = false` and 0x35c91b0 (1,282
bytes) is the copy for `true`. Three codegen units give the same division of
roles, but no probe body matches either. No component gate changes.
