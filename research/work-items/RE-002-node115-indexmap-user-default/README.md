# IndexMap::entry(user).or_default() for a 64-byte per-user row (0x26f6bd0)

- Component: foundation; dependencies: vendored-crates. Issues: #11389 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `ffb93d8c1c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,054 bytes, 966 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x26f6bd0` | 1,054 | main | `<indexmap::map::core::entry::Entry<[u8; 20], base::Fours>>::or_default` |

Builds: `main` is `harness/Cargo.toml`, 2 units.

`0x26f6bd0` (1,054 bytes, 22 call sites) is `indexmap 2.7.1` `Entry<[u8; 20], V>::or_default` with hashbrown 0.15.2, called from the fee, volume and exchange code.

Observed in the node:

- Bucket stride 0x60: hash at 0, value at +8 (64 bytes), 20-byte key at +0x48.
- The default value is 48 zero bytes, then the 12 bytes `0x00f6401a, 0, 0` at +0x30, then the bytes 0, 2, 0 at +0x3c. The first 60 bytes are written to the stack before the table is probed and copied as one block after it.
- `0xf6401a` is chrono's packed date 1970-01-01, so the 12 bytes are `NaiveDateTime::default()`.

Inferred (examples that compile to the same bytes, not observed types): the split of the 48 zero bytes into integers, `bool`, `Option<bool>` and `u8` for the three tags, and all names. The store order (32 zero bytes, date, 16 zero bytes) agrees with a date declared between the fourth and the fifth word.

The chrono release decides the stack copy: 0.4.38, the release that the panic locations of the node name, gives these bytes; 0.4.41, 0.4.45 and 0.4.46 store the constants directly into the bucket (1,026 bytes).

Build devices: 2 codegen units; three rows of the same layout with different field spelling, three users of each, so that `insert_unique` is inlined into `or_default`; the crate `base` holds the growth paths (`RawVec::grow_one`, `RawTable::reserve_rehash`), which the node reaches through slots.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 6 equal body; 1 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x43bbdb0` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h3 (RE-002-node115-vecdeque-growth-link) | different body: 38 bytes built, 100 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`, `indexmap/src/map/core/entry.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-indexmap-user-default/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-indexmap-user-default/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
