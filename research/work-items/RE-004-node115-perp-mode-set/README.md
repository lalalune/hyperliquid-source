# RE-004 (`#3908`): node #115 perp asset mode setter FDE

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256` (`base` crate default), `tikv-jemallocator` 0.6.0 global allocator
- **Claim status**: observation for the byte comparison; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can the 758-byte FDE at `0x4472ba0` be reproduced from independently authored Rust?

## Result

1 complete first-party FDE / 758 B, 0 non-relocation differences, 695 B raw-equal (18 relocation fields, 72 B, masked).
`census.py --verify --rebuild` rebuilds the harness offline and reproduces the body; the commands and outputs are in `offline.log`.

| FDE | Bytes | Reconstruction |
| --- | ---: | --- |
| `0x4472ba0..0x4472e96` | 758 | `harness/l1/src/mode.rs` `set_mode_4472ba0` |

## Observed semantics

The function takes `(meta: &mut _, asset: u64, mode: u8)` and returns nothing.

1. It calls the GOT slot `0x64eaab0` (`0x44789d0`, unregistered, 0x178-byte frame) with `meta` and receives an owned
   `L1Map<u64, V>` (hybrid `VecDeque<(u64, V)>` / `BTreeMap<u64, V>`, niche `i64::MIN` in the first word for the tree form).
   `V` is 32 bytes and is itself an `L1Map`: its length is the word at `+0x18` in both forms, and the slice drop `0x452e430`
   frees 0x58-byte rows or walks a tree with `IntoIter::dying_next` (`0x3911880`), so the inner map holds 88-byte entries with
   no drop of their own.
2. `get(&asset)`: the ring form uses `VecDeque::binary_search_by` (`0x45595b0`, out of line), the tree form an inline search.
3. Only when the entry exists **and** the inner map is empty: if `mode > 6` the error tag `0x41` is built; otherwise, if
   `asset / 10000 == meta+0x50` and `asset % 10000 < len` of the 32-byte row vector at `meta+0`, the byte at row `+0x1d` is
   set to `mode`; else the error tag `0x64` (`UnknownAsset`). Both errors carry `asset` and are dropped at once through
   `drop_in_place::<L1Err>` (`0x44e0810`), so the result of the operation is ignored.
4. The map is dropped: `BTreeMap::drop` (`0x392ee30`) or the inlined `VecDeque::drop` (two slice drops with a landing pad,
   then the buffer free).

## Owner

The owner table (`RE-001-node115-function-owners`) gives a lead `component:assets` by inventory. The function has no
direct caller and no panic Location; it is referenced only from the GOT slot `0x64e6ba0`. It writes a byte in the perp
universe rows and uses the perp asset numbering (`dex * 10000 + index`) that `RE-015-i3924-dexreg-perp-in-dex` decodes, so it
stays with `assets`. The meaning of the byte (a mode with seven values) and of the `0x44789d0` map are not established.

## Source shapes that decide the bytes

Observations from development builds of this harness (not part of `offline.log`), not claims about the node source text:

- The operation is written `if mode > 6 { Err(..) } else { if let Some(row) = .. { ..; return Ok(()) } Err(..) }`. With
  `mode <= 6` first, the error block is placed after the success path; with `return Err` plus `?`
  on `ok_or_else`, the two error tags are stored separately instead of through one register.
- `ok_or(UnknownAsset(asset))` builds the error eagerly and drops it on the success path as well.
- `let Some(m) = sets.get(&asset) else { return; };` gives the two inlined copies of `VecDeque::drop` (miss path and end)
  that the node has.
- Two company functions that drop `Result<_, L1Err>` keep `drop_in_place::<L1Err>` out of line; with only this user it is
  folded away.
- The callee stand-in for `0x44789d0` lives in another crate (`base`), so it stays a GOT call.

## Limitations

- Relocation targets are not placed: calls, GOT slots and constants are masked.
- The inner value type is a stand-in (`L1Map<u64, Vec<u64>>`). The node-faithful `L1Map<[u64; 11], ()>` (88-byte keys, as in the
  `0x452dce0` drop of `RE-001-i3906-foundation-l1map-drops-wave2`) keeps `VecDeque::drop` out of line in this harness (development build, not logged), so the slice drop is a boundary whose body is not modelled; only its call sites are compared.
- `0x44789d0` is a `black_box` stand-in in `harness/base/src/lib.rs`. `PerpMeta` and the 32-byte row are `repr(C)` stand-ins
  with only the observed fields placed.
- Nothing here was executed from the node binary.

## Replay

```sh
p=research/work-items/RE-004-node115-perp-mode-set
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_perp_mode_set_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler. Negative controls in the test module:
a flipped non-relocation byte, a shifted FDE bound and a foreign dependency tag all fail verification.
