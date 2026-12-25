# RE-002 #11389 · StackJob::execute of a ThreadPool::install collect in node #115 (part p20)

- Component: foundation; dependency: vendored-crates (rayon 1.10.0, rayon-core 1.12.1). Issue: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node is run. No gate is requested.

## Result

`0x565dc10` (360 bytes, 299 raw-equal, 17 relocation fields) equals, outside its fields, the body rustc 1.95.0 emits
for `<StackJob<LatchRef<LockLatch>, F, R> as Job>::execute` in `harness/` (16 codegen units). Length, every byte
outside the fields, the unwind program and the exception table are equal; every field resolves to the address
bound in `cases.json`. 360 bytes newly registered in `research/byte-windows/dep-p20-install-collect.json`.

Observed in the node body: the job is the `in_worker_cold` job of `ThreadPool::install` (assertion text of length
0x36 and Location 0x64a88b0, `LockLatch` set 0x565be80). The closure `F` is two references at job +0x20 (a
`Vec`-like value: pointer at +8, length at +0x10; the `Option<F>` niche) and +0x28 (one byte, read after the
worker-thread check). The body builds an empty `Vec`, calls `<Vec<T> as ParallelExtend>::par_extend`
(0x3d9ce60) with a 24-byte map iterator (slice pointer, length, address of the copied byte), drops the old job
result (0x5620c90) and stores a 32-byte result: the `Vec` and the first captured reference. The panic tag is
0x8000000000000002.

Build that reproduces it (`harness/src/main.rs`):
`pool.install(move || { let s = v; let f = *flag; (s.par_iter().map(|x| g(x, f)).collect::<Vec<T24>>(), s) })`.
Variants tried during development (returning only the `Vec`, a non-`move` closure, naming `flag` before `v`) did not
reproduce the body; they are not logged and are not part of the evidence.

Callee basis (`records.json`, `referents`): every called function compiles to a body equal to the node function;
all of them are already registered by other packets.

## Method

`verify.py` is a copy of the one in `RE-002-node115-timeout-verify-jobs`; `harness/` is that packet's harness with a
new `src/main.rs` (lock unchanged apart from the package name).

- `python3 verify.py` replays `records.json` and `bodies.bin` against the node.
- `python3 verify.py --controls` replays corrupted inputs (8 rejected, 1 not applicable).
- `HLM_TARGET=<dir> python3 verify.py --rebuild` rebuilds (rust 1.95.0, crates offline) and requires the same body.

## Limits

`T24`, the element type, `g` and the 16-unit count are stand-ins and build devices. The caller and the element types
in the node are not identified here.
