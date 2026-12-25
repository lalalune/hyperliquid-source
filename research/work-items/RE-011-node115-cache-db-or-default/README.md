# RE-011 · CacheDB commit build: `Entry<Address, DbAccount>::or_default` (0x29aef60) and the `OnceLock<Bytecode>` init closure (0x22f3160)

- **Issue**: #11390 (settles the two std rows 0x29aef60 and 0x22f3160 under Remaining work). **Target**: Linux x86-64 node #115,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source build**: [build.sh](build.sh) is the build of [RE-011-i3922-cache-db-commit-basic](../RE-011-i3922-cache-db-commit-basic/)
  variant b (revm-database 41.0.0, revm-bytecode 41.0.0, alloy-primitives 1.6.1, foldhash 0.2.0, rustc 1.95.0, ThinLTO), with one
  added flag, `--remap-path-prefix=SYSROOT/lib/rustlib/src/rust=/rustc/COMMIT`, so that std panic locations name
  `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/...` as the node does. No new Rust source: that build already
  emits both instances out of line. [check.py](check.py) loads the parent checker and only changes the wanted functions, so
  the frame, LSDA, relocation-graph, data-corruption, omitted-field and two-build controls are the same.
- **Credit**: no new extent. Both extents were registered as census rows (unmatched same-extent candidates), which are kept as
  `prior_candidate`: `node115-i3929-hse2-29aef60` and `node115-i3929-hse2-22f3160`.
  Dependency `rust-std` for both (std HashMap entry and Once code over revm types). Component: `evm-rpc` for or_default
  (its only caller is the CacheDB commit 0x2950340, registered by the parent under evm-rpc); `foundation` for the closure,
  as before (its OnceLock::initialize has 17 callers in several components). No gate change.

## Result (observation, [offline.log](offline.log))

| Start | Bytes | Equal outside relocation fields | Raw-equal | Fields (equal / open) | LSDA rows |
|---|---:|---:|---:|---|---:|
| `0x22f3160` | 535 | 471/471 | 474 | 16 (14 / 2) | 6 |
| `0x29aef60` | 766 | 706/706 | 706 | 15 (11 / 4) | 4 |

No field resolves to a differing body. Open fields are imports without a body in this build: `_rjem_malloc` and
`_Unwind_Resume` for the closure; foundation's `PER_HASHER_NONDETERMINISM` (local-exec TLS, offset -1400 in both,
twice), `GLOBAL_SEED_STORAGE` and `_Unwind_Resume` for or_default. Equal references include KECCAK_EMPTY (0x4585a0),
the `Bytecode::default_ref` OnceLock state (0x64fdfc0), `OnceLock<Bytecode>::initialize` (0x22f39c5),
`Arc<BytecodeInner>::drop_slow` (0x5bde820) and the std panic locations. Both builds give the same bodies.

## What separated the earlier candidates (observation, then inference)

- 0x29aef60: the census probe used alloy-primitives 1.5.2. In 1.4.x and 1.5.x `FbBuildHasher` (behind `U256Map`, the
  revm-database 41.0.0 storage map) wraps rustc-hash; in 1.0 to 1.3 and again in 1.6.1 it wraps `foldhash::fast::RandomState`
  (crate sources). The node seeds the new account's storage map through foldhash, as this build does.
- 0x22f3160: with the parent build unchanged the code bytes already agree, but two std panic locations name the local
  rust-src path (110 and 120 bytes) where #115 has 76 and 86 bytes, so the reference graph rejects the data; the remap
  fixes both (negative result in offline.log). The store-order difference of the census candidate does not occur in this
  crate graph (inference: it depends on the instantiating graph, not on settings tried before).
- Without the remap, or_default still matches but its two callees above resolve to bodies with other bytes; with it they are equal.

## Reproduce

```sh
set -e
q=research/work-items/RE-011-node115-cache-db-or-default
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-i3922-cache-db-commit-basic/Cargo.toml
mkdir -p work
bash "$q/build.sh" work/or_b1
bash "$q/build.sh" work/or_b2
python3 -B "$q/check.py" work/or_b1 work/or_b2
python3 tools/run_tests.py --only tests/test_node115_cache_db_or_default.py
```

`--write` refreshes bodies.bin and records.json; `--register` writes both windows (shard
`research/byte-windows/dep-rust-std-cache-db-or-default.json`) after an overlap check. Nothing built here is run, and
neither is the captured node. Code here is MIT.
