# RE-011 · `Entry<Address, DbAccount>::or_default` from the CacheDB commit build (0x29aef60)

- **Issue**: #11390 (settles the std row 0x29aef60 under Remaining work). **Target**: Linux x86-64 node #115,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source build**: the unchanged build of [RE-011-i3922-cache-db-commit-basic](../RE-011-i3922-cache-db-commit-basic/)
  (`build.sh DIR b`: revm-database 41.0.0, alloy-primitives 1.6.1, foldhash 0.2.0, rustc 1.95.0, ThinLTO). No new
  source: that build already emits the instance out of line. check.py loads that packet's checker and only changes the
  wanted function, so the frame, LSDA, relocation-graph, data-corruption, omitted-field and two-build controls are the same.
- **Credit**: window `node115-cache-db-or-default-29aef60`, component `evm-rpc` (the CacheDB commit 0x2950340 is
  its only caller, registered by the parent packet under evm-rpc), dependency `rust-std` (std HashMap entry code over
  revm-database types). The extent was already registered as the census row `node115-i3929-hse2-29aef60` (an unmatched
  same-extent candidate, 691/766 raw); that row is kept as `prior_candidate`. No new extent, no gate change.

## Result (observation, [offline.log](offline.log))

| Start | Bytes | Equal outside relocation fields | Raw-equal | Fields (equal / open / differs) |
|---|---:|---:|---:|---|
| `0x29aef60` | 766 | 706/706 | 706 | 15 (9 / 4 / 2) |

- Equal references: the revm-bytecode `Bytecode::default_ref` OnceLock state (0x64fdfc0, twice), KECCAK_EMPTY
  (0x4585a0), the foldhash global-seed init (0x1770b40), `panic_in_cleanup` and three read-only constants.
- Open (imports without a body in this build): foldhash `PER_HASHER_NONDETERMINISM` (local-exec TLS, offset -1400 in
  both, twice), `GLOBAL_SEED_STORAGE`, `_Unwind_Resume`.
- Differing callees (bodies this build has with other bytes): `OnceLock<Bytecode>::initialize` (0x22f39c5) and
  `Arc<BytecodeInner>::drop_slow` (0x5bde820).
- Both builds give the same body; the instruction stream is the same as the target (162 instructions).

## Why the earlier census candidate missed (observation, then inference)

The census row came from a probe with alloy-primitives 1.5.2. In 1.4.x and 1.5.x `FbBuildHasher` (behind
`U256Map`, the revm-database 41.0.0 storage map) wraps rustc-hash; in 1.0 to 1.3 and again in 1.6.1 it wraps
`foldhash::fast::RandomState`. The node seeds the new account's storage map through foldhash's per-hasher TLS
counter and global seed, which this build with alloy-primitives 1.6.1 reproduces. So the version of alloy-primitives,
not of revm-database, separated the candidate (inference from the two builds and the crate sources).

## Reproduce

```sh
set -e
p=research/work-items/RE-011-i3922-cache-db-commit-basic
q=research/work-items/RE-011-node115-cache-db-or-default
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
mkdir -p work
bash "$p/build.sh" work/or_b1 b
bash "$p/build.sh" work/or_b2 b
python3 -B "$q/check.py" work/or_b1 work/or_b2
python3 tools/run_tests.py --only tests/test_node115_cache_db_or_default.py
```

`--write` refreshes bodies.bin and records.json; `--register` writes the window (shard
`research/byte-windows/dep-rust-std-cache-db-or-default.json`) after an overlap check. Nothing built here is run, and
neither is the captured node. Code here is MIT.
