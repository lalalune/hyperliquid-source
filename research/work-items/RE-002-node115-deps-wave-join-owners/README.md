# RE-002 #11390 · more rayon-core fork-join code in node #115: owning producers and pool entry

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation. Credit is `vendored-crates`, or `rust-std` for functions of std.
Question: which captures and results do the fork-join functions have that
[the first packet](../RE-002-node115-deps-wave-join/README.md) did not reproduce?

## Result

82 complete FDEs, 43,624 bytes, match compiled library functions outside their relocation fields.
39,073 bytes are raw-equal. 50 compiled shapes cover them.
60 of them, 35,300 bytes, are registered from this packet. The other 22 were registered by other
packets first and earn no new credit here.

| Crate | Kind | FDEs | Extent |
|---|---|---:|---:|
| rayon-core 1.12.1 | jobs, `in_worker_cross`, `in_worker_cold`, join closure, drop glue | 53 | 30,084 |
| std, rustc 1.95.0 | `LocalKey::with` around `in_worker_cold` | 27 | 13,398 |
| crossbeam-epoch 0.9.21 | drop glue | 2 | 142 |

## Observations

- 0x3f12810 (486 bytes, 6 copies) copies an 11-word closure into a job. Its unwind path writes an
  empty slice (dangling pointer 8, length 0) at words 3 and 8. That is the drop of an owner that takes
  a borrowed slice out of itself. 0x3f120e0 (2 copies) has 13 words and the slices at words 3 and 9.
  0x4f08c10 (3 copies) has 15 words and a dangling pointer of 1, so its elements have alignment 1.
- 0x3f136d0 and 0x3f13ab0 put a 64-byte result behind a first word whose values 0 to 2 are used, and
  their closure ends in a `bool`.
- 0x4f0c230 and 0x4f09a30 return 144 bytes. The first byte has 47 used values (0 to 0x2e).
- 0x3f11110 and 0x4f08fb0 return two bytes; the first has 5 used values.
- 0x4f09cd0, 0x4f09eb0, 0x4f0a400 and 0x4f0ae80 take a closure of one word, each from one caller that
  calls it twice. 0x4f0c910 and 0x4f0a710 take two and three words.

`src/main.rs` is an independent probe: a join with the capture pattern of a recursive splitter, over
producers that own or borrow, capture sizes 0 to 12 words, and 14 result types. `ThreadPool::install`
gives the one- to three-word closures. It is one binary crate with the allocator adapter of the first packet.

## Method and limits

[census.py](census.py) runs the matcher and gates of the first packet unchanged: complete FDE, equal
length, every byte outside four-byte relocation fields equal, exact check of the linker rewrite of
thread-local loads, a dependency symbol, and no first-party panic Location. Four codegen-unit counts
(16, 1, 2, 3) are searched. Six matches whose symbols belong to the probe or to plain sysroot glue were rejected.

- Relocation fields are masked in the comparison. `destinations` in census.json lists where each field points
  in #115. These values are read from #115. They are not predicted by the build and not checked against the callee.
- The closures and results are stand-ins. A match fixes size, alignment, niche and drop shape. It does not name
  the node code that forks. The probe type with 47 states is not a recovered type.
- The probe does not use rayon itself.
- One compiled body serves several copies whose job and drop callees differ.
- The crate versions are those vendored under `src/net-utils`. A match does not show that #115 uses the same version.
- No component gate changes. Crates are MIT OR Apache-2.0. The allocator adapter is MIT.

## Replay

Linux x86-64, Python 3.12, rustc and cargo 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-join-owners
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_deps_wave_join_owners_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean build sets to select identical records. It skips rows registered by
other packets, so later registrations can shrink its output. Results are in [offline.log](offline.log).
