# RE-009: node #115 `db/src/db_hub.rs:51` generic table constructor (6 FDEs, partial identity)

- Component ID: `storage`
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none (private source); semantic reference `src/node115-db/src/db_hub.rs` (`DbKind`, `dhs_writer_name`)
- Claim status: observation (layout, conditions, copy equivalence); inference (source shape); unresolved (byte identity)
- Scope included: the six 1,056 B FDEs that reference `db/src/db_hub.rs:51:18`. Excluded: callees `0x1546700`, `0x1546000`, the Debug formatter, drop glue, the lazy initializer `0x1568de0`.

## Reproduce

```bash
make fde-index   # ignored local work/index/node-115-fde.tsv, used for extent checks
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-node115-db-hub-table-constructor/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-node115-db-hub-table-constructor/verify.py --rebuild
```

Static mode reads the ELF, `readelf -rW` RELATIVE relocations and `objdump -d`; it never executes the target. `--rebuild` needs `rustc +1.95.0` and `tikv-jemallocator =0.6.0` in the cargo cache, and writes only under ignored `work/`.

## Evidence (observations)

| FDEs | CGU group | Location record | prefix table | Debug formatter |
|---|---|---|---|---|
| `0x3d4c7c0..0x3d4cbe0`, `0x3d4cbe0..0x3d4d000`, `0x3d4d000..0x3d4d420` | a | `0x646e350` | `0x6479df0` | `0x3d5ca00` |
| `0x57c58d0..0x57c5cf0`, `0x57c5cf0..0x57c6110`, `0x57c6110..0x57c6530` | b | `0x649d960` | `0x64b1038` | `0x57e9350` |

- All six bodies are identical after masking branch targets and RIP-relative displacements. Within a group they differ only in the landing-pad drop call for the first output field (for example `0x3934540` vs `0x392e6b0`): three monomorphizations per codegen unit over one generic parameter.
- ABI: `rdi` = 0xf8-byte return slot, `esi` = kind byte (0..28), `rdx` = hub. Hub map `BTreeMap<shard enum, Arc<_>>` at hub `+0x18/+0x20` (root/height); node keys at `+0x64`, len `u16` at `+0x62`, values at `+0x08`, edges at `+0x70`; key compare is signed on zero-extended bytes (derived enum `Ord`).
- Sequence: shard select by bit tests (`0x031ffeff` -> 0, `0x00e00100` -> 1, else 2); force a crate-local `LazyLock` at `0x64f01c0` (Once word `0x64f01d8`, accessed RIP-direct, value unused); first field = `Some(empty BTreeMap)` iff shard != 2 and kind <= 20 (the shard-2 branch skips the compare); 2-byte prefix from the per-CGU table copied into a fresh `Vec<u8>` (cap 2); `hub.dbs[&shard]` (panic "no entry found for key" at `db/src/db_hub.rs:51:18`), `Arc` clone with overflow abort.
- Writer field: `STATIC_CONFIG` (`0x64f06c0`, via GOT `0x64e0918`, Once at `+0x50`) byte `+0x48` tested with `(b-10) < 23 && (0x41fe01 >> (b-10)) & 1` (b in {10, 19..=26, 32}) OR kind not in 21..=23 (`(k-24) as u8 < 253`) gives `None` (niche `0x8000000000000000` in the first word). Otherwise `format!("dhs/{kind:?}")` (template `0x431b95`), `0x1546700(&str) -> 24 B`, `0x1546000(24 B) -> 0xb0 B`, then the String is freed.
- Output layout: `+0x00` `Option<BTreeMap>` (tag, root, height, len); `+0x20` `{Vec<u8> prefix, Arc, kind u8}` (dropped together by `0x3d545e0` on unwind); `+0x48` 0xb0-byte `Option<writer>`.

## Implementation and comparison

`model/` holds an independent clean-room harness (`base.rs`, `lib.rs`, `main.rs`, `kind.rs`, plain Rust). `offline.log` holds the raw output of `verify.py --rebuild` with the rustc version; the static pass and the rebuild numbers above come from it. Findings from the model, checked against that rebuild:

- `new` must be crate-private (`pub(crate)`) so the lazy static stays hidden and is accessed RIP-direct as in the target; a `pub` generic exports the static and forces `GOTPCREL`.
- `codegen-units = 256` keeps the instantiation outside the unit of its callers, so LLVM does not promote the `hub` argument (with 16 units it became `(root, height)` in two registers).
- Writing the config test as a `match` on the byte gives the `0x41fe01` bit test of the target; writing the kind test as `kind < EvmTxs || kind > EvmBlocks` gives the `add -24; cmp 0xfd` form.
- A shard-dependent cache test reproduces the jump-threaded shard-2 branch.

Current result (`--rebuild`): 1,016 B vs 1,056 B, 227 vs 234 instructions, 207 changed normalized lines. **Not a match.** Remaining divergences: (1) the shard `match` in the model becomes an i8 lookup table for kinds < 26, while the target keeps three `bt` branches with the lazy check tail-duplicated into each; (2) stack-slot assignment for the format, `0x1546700` and `0x1546000` temporaries (the target reuses `rsp+0x58` for the String, the 24 B value and the writer tail); (3) frame size `0x1c8` vs `0x1b8`.

## Results and limitations

- Matched windows: 0 / 6 (0 / 6,336 B). No gate is requested and `identity` stays false.
- The six-window equivalence and the 2 CGU x 3 instantiation structure are established, so one exact source would account for all six windows once callee displacements are masked.
- Unknown: the cache key/value types, the identities of `0x1546700` / `0x1546000` (home-relative path check, then a 0xb0-byte writer), and what the forced lazy at `0x64f01c0` initializes (`0x1568de0` builds a hashbrown table).
- Next question: which source form of kind -> shard keeps a switch with non-trivial arms through SimplifyCFG (no lookup table), for example a shard `match` whose arms return non-constant values, or a lazy deref reached separately inside each arm?
