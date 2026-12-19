# RE-009 #3910 • EVM hub directory owner (0x57c42d0, 0x5b722c0)

- Component ID: `storage` (issue #3910)
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: base 5e4ffe63b6
- Claim status: observation (target bytes and bindings), inference (names,
  the 0x38b3ad0 consumer link)
- Scope: the FDEs 0x57c42d0 and 0x5b722c0 and their immediate bindings.
  Excluded: callers, `OwnedDbDir::new` internals, vtable method bodies.

ELF virtual addresses. Static analysis and offline Rust builds and tests
only; no captured executable was run.

## Question

The [owner-checked inventory](../RE-009-i3910-storage-inventory-owners/README.md)
lists `0x57c42d0..0x57c4412` (322 B) as an uncompared storage lead. What
does it build, and does an independent rebuild match it?

## Observations (target bytes, checked by `verify.py`)

- 0x57c42d0 renders its 24-byte String argument with the inlined
  `ToString`: `core::fmt::write` (slot 0x64df6f0 → 0x1680500) into a new
  String through the String `fmt::Write` vtable 0x64b0bb8, template
  0x43b857 (`c0 00`, `{}`) and `<&T as Display>::fmt` 0x1696d50, so the
  argument is a `&&String`. On error it calls `unwrap_failed` (0x64df6a0 →
  0x1680c30) with the 55-byte text at 0x936246, error vtable 0x64b0c30 and
  the Location 0x64b0be8 (`.../library/alloc/src/string.rs:2916:14`).
- It moves the rendered String into the frame, sets `edx = 2` at 0x57c4353
  and calls 0x5162610 (registered `node115-dcopy-5162610`, the 370 B
  `BTreeMap::from_iter`). The iterator is the scalar pair (pointer to the
  rendered String, tag byte 2). 0x5162610 calls 0x5b722c0 at +0x13.
- 0x5b722c0 tests the tag against 3 (0x5b722d6, the None niche of a
  three-variant enum), allocates one 16-byte row, formats with template
  0x43aa84 (`{}/{}`) using String Display 0x543c610 on the pointer and
  slot 0x64e2078 → 0x1696db0 (`RocksDbShard` Display: Exchange, Rpc,
  EvmState), and passes the result through slot 0x64e20c0 to
  `OwnedDbDir::new` 0x16961b0. It stores the tag at +0 and the pointer at
  +8. Its cleanup is 0x5b0fc60, which releases directories through slot
  0x64e2100 → 0x1697d00, the same drop as the core collector 0x5b80150.
- 0x57c42d0 then stores the argument at +0 and the map at +0x18 of the
  48-byte result and only afterwards frees the rendered String.

So this is the EVM counterpart of the core root 0x57c4420
([RE-015 db_hub dir](../RE-015-node115-db-hub-dir/README.md)) and its
collector 0x5b80150 ([core owners](../RE-009-i3910-b-hub-owners/README.md)):
a map with the single key EvmState (tag 2) owning `{root}/EvmState`.
Tag 2 printing as EvmState is checked through the 0x1696db0 string table.
The 48-byte result matches the input size of the EVM hub constructor
0x38b3ad0 noted in [hub ownership](../RE-009-node115-db-hub-ownership/README.md)
(inference; that call edge is not checked here).

## Reconstruction

[evm_directories.rs](../../../src/node115-db/src/owned_db_home/evm_directories.rs)
adds `EvmHubRoot` and `EvmDirectories::acquire`. The names are stand-ins;
the recovered facts are the String layout, the `{}` rendering of
`&self.root`, the one-element option iterator, the closure that borrows a
local String, `format!("{dir}/{shard}")`, `OwnedDbDir::new`, the field
order and the late free of the rendered root. The harness links the
production module with the [owner](owner/owner.rs) and registration crates
of the core study, rustc 1.95.0, ThinLTO, opt-level 3, overflow checks,
256 codegen units and tikv-jemallocator 0.6.0 (gcc-13, stats and profiling),
with `--emit-relocs`.

## Comparison

| FDE | Bytes | Raw equal | Relocation fields | Registered |
| --- | ---: | ---: | ---: | --- |
| 0x57c42d0..0x57c4412 | 322 | 279 | 13 | storage, first party |
| 0x5b722c0..0x5b723e0 | 288 | 257 | 10 | storage, `rust-alloc` dependency |

Every difference lies inside a four-byte PC32, PLT32 or GOTPCREL field
emitted by the linker. For each field [records.json](records.json) keeps
the source symbol, both operands and resolved destinations. The verifier
requires each destination to have the target role: the same imported or
GOT-resolved function, the same template bytes, panic text, Location file
suffix, line and column, and vtable size, alignment and relocated-slot
pattern. The called helpers 0x1696d50 (23 B), 0x543c610 (20 B),
0x1696db0 (78 B) and the map collector 0x5162610 (370 B) are also compared
outside their own relocation fields and the linked map must call the
linked vector. These helper comparisons earn no credit (all four are
already registered). [rebuilt.hex](rebuilt.hex) holds the two unmodified
linked bodies; two independent links give the same executable digest.

## Negative controls (`controls.py`, logged)

| Module variant | 0x57c42d0 | 0x5b722c0 |
| --- | --- | --- |
| production | 322 B, 0 outside fields | 288 B, 0 outside fields |
| rendered root moved into a by-value helper | 322 B, 51 bytes differ (String freed before the stores) | matches |
| helper borrowing `&String` (closure captures `&&String`) | 334 B | 288 B, 0 outside fields, but the formatter field binds `<&T as Display>::fmt`; the binding check rejects it |
| same helper with a `move` closure | matches | 329 B |
| `[EvmState].into_iter()` | 356 B | 237 B |

The `borrowed_helper` row is why the masked comparison alone is not
accepted: the field-by-field binding check is what separates it.

## Unknowns and limits

- The original type, method and module names are not recovered.
- The caller state machines (0x5a68242, 0x5a6c40c) and the consumer
  0x38b3ad0 are not compared here.
- Vtable method bodies, `OwnedDbDir::new` and deeper callees are not
  compared beyond the listed helpers. No gate changes; `identity` stays
  false and `total_function_windows` stays null.
- Next question: does the core root 0x57c4420 also inline a production
  `acquire_core_directories`-style module, so that RE-015's stand-in
  `open_db` closure can be replaced by the production collector while both
  roots still compare?

## Evidence

Change types: non-ui

Proof of change: two windows (610 B) relocation-qualified with every
binding role-checked; six unit tests flip every byte of both bodies on
both sides (2 × 610 mutations), swap three GOT referents, substitute the
`&&String` formatter, alter four data items and shorten the FDE extent.

Runtime logs: [offline.log](offline.log) (rebuilds, controls, tests).

```sh
p=research/work-items/RE-009-i3910-evm-hub-owners
export CARGO_HOME=$(mktemp -d "$PWD/work/empty.XXXXXXXX")
bash "$p/rebuild.sh" work/storage-evm/rebuilt
bash "$p/rebuild.sh" work/storage-evm/rebuilt-2
python3 -B "$p/verify.py"
python3 -B "$p/controls.py"
python3 -B -m unittest discover -s tests -p test_storage_evm_hub_owners_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/Cargo.toml --target-dir work/storage-evm/tests
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
