# RE-012 #3927, dec24 wave 37: opening a RocksDB without column families (1 FDE, 1,632 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x5828160` equals `DB::open::<&String>` of the published `rocksdb` 0.21.0 crate outside the relocation fields, over its
  complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.

| Function | Bytes | Tag | What it is |
| --- | ---: | --- | --- |
| `0x5828160` | 1,632 | node-runtime, `vendored-crates` | `DB::open`, with `open_cf` and its inner function inlined |

This is library code, not node-specific logic. The component is that of its only direct caller, `0x5a64aa0`
(`node/src/gossip_config.rs`, open).

## Observed

- The function converts the path to a C string, creates the directory (mode 0777, recursive), calls the raw open
  `0x5828940` and copies the path into the result. The column family branch is folded away.
- `0x5828940` has two callers: this function and the storage open `0x57c6530`, which has the same body inlined. The harness
  builds `0x5828940` too (238 B, equal outside relocation fields). It is registered elsewhere; no new credit.

## What the bytes required

- The crate is used from the repository's vendored copy without changes. The
  [earlier match of `0x57c6530`](../RE-009-i3910-owned-open/) added `inline(never)` to `open_raw`. That is not needed: if the same
  unit has another access mode (read-only or secondary), the compiler does not know the mode early and keeps `open_raw`
  apart. If nothing calls that other function, the linker drops it, and the mode is folded at link time.
- `to_cpath` must share a codegen unit with `DB::open`, and the B-tree code must be in another one. The
  [library crate of the harness](harness/home/src/lib.rs) gets that with 2 units and two small functions of ordinary storage
  code (a map insert and a put).

## Inferred, not established

- That the node's storage crate exports an unused opener with another mode. It is one natural cause that gives the bytes,
  not the only possible one. The helper functions of the harness have no known counterpart in the node.
- The path type `&String`. A `&PathBuf` gives the same code here.
- The bodies of the other callees are not compared here.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands on
an FDE start or in the PLT, that referents and destinations correspond one to one, the addresses of four known symbols
and three texts. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, requires the committed body and
compares `open_raw`. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural
corruptions. The `librocksdb-sys` stand-in has only the vendored declarations: no C++ is built or linked.
