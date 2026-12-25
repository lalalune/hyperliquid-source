# RE-002 #3923 · rayon-core pool entry from outside a pool: an owning closure in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Allocation: abci part list (abci-p03). Credit is `rust-std` for `LocalKey::with` and `vendored-crates`
for rayon-core; none of it is first-party abci code. Question: which closure and result give the
`LocalKey::with` body at 0x4f0d6b0 (543 bytes), and does the same probe reach other free rayon FDEs?

## Result

3 complete FDEs, 1,265 bytes, match compiled library functions outside their relocation fields;
1,106 bytes are raw-equal. None was registered before this packet.

| Start | Bytes | Raw-equal | Symbol | Codegen units |
|---|---:|---:|---|---:|
| 0x4f0d6b0 | 543 | 466 | `std::thread::local::LocalKey<T>::with` around `Registry::in_worker_cold` | 16 |
| 0x5448ea0 | 309 | 262 | rayon-core `StackJob<L, F, R>::into_result` | 2 |
| 0x59eae00 | 413 | 378 | rayon-core `Registry::in_worker_cross` | 2 |

## Observations (from the #115 bytes)

- 0x4f0d6b0 takes a 0x60-byte closure: 11 words of the user closure, then the registry. On a failed
  thread-local access it drops only words 0 to 2 of the closure, as a `Vec` of 24-byte elements
  (element drop 0x5b0c670, out of line), and frees its buffer, so the other 8 words have no drop.
- The job result is 40 bytes. `JobResult::None` is 0x8000000000000001, so the result already uses
  capacity niche 0x8000000000000000. The job drop 0x4f35f30 drops an `Arc` at result word 4 and then
  frees a byte buffer at words 0 to 2, so the result is laid out like `Option<(Arc<_>, String, u64)>`.
- The element drop 0x5b0c670 walks 0x70-byte elements and skips those whose u16 at offset 0 is 0x1a2.
- In #115 the cleanup call of the closure drop at +0x1f7 is an invoke with a `panic_in_cleanup`
  pad. A probe whose element drop cannot unwind turns it into a call and differs in 8 bytes
  (+0x1fc to +0x203), so the element type has a drop that may unwind.

## Probe (stand-ins, not recovered node types)

[src/main.rs](src/main.rs): `ThreadPool::install` with a closure that owns `Vec<Vec<Entry>>` and
eight borrowed words and returns `Option<(Arc<Node>, String, u64)>`. `Entry` is `Option<Big>`, where
`Big` is a `repr(u16)` enum of 418 states, one holding a boxed `dyn Fn` (its drop is an indirect
call that may unwind). So `Entry` is 112 bytes and its empty state is tag 418 = 0x1a2. The probe also
forks from outside the pool over two owning drains of `(u64, Vec<Entry>)`, the element layout that
the free 2,225-byte `in_worker_cold` at 0x295b330 drops. That function is **not** reproduced: in the
probe the element drops of the drains stay out of line (its largest cold-path body is 1,058 bytes).
It stays open.

The probe uses the allocator adapter of the first packet and the rayon-core 1.12.1 and crossbeam
sources vendored under `src/net-utils`. A match fixes size, alignment, niche and drop shape, not the
node code that enters the pool. The caller of 0x4f0d6b0 is the large node function at 0x59ec200 that
writes `visor_abci_state` (node/src/node.rs).

## Method and limits

[census.py](census.py) is the matcher of
[RE-002-node115-deps-wave-join](../RE-002-node115-deps-wave-join/README.md), used as in
[RE-002-node115-deps-wave-join-owners](../RE-002-node115-deps-wave-join-owners/README.md): complete FDE,
equal length, every byte outside four-byte relocation fields equal, exact check of the linker rewrite of
thread-local loads, a dependency symbol and no first-party panic Location. Codegen-unit counts 16, 1, 2
and 3 are searched. Relocation fields are masked; `destinations` in census.json lists where each field
points in #115. Those values are read from #115, not predicted by the build. Probe symbols earn nothing.
No component gate changes. The probe is MIT; the crates are MIT OR Apache-2.0.

## Replay

Linux x86-64, Python 3.12, rustc and cargo 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-install
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_deps_wave_install_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean build sets to select identical records. It skips rows registered
by other packets, so later registrations can shrink its output. Results are in [offline.log](offline.log).
