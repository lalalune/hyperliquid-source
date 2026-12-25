# RE-004 (`#3908` Batch 16): node #115 token flag map FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 2`, harness `one` crate `codegen-units = 1`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can two `assets` FDEs with `spot_meta.rs` panic locations be reproduced from independently authored Rust?

## Result

One active complete first-party FDE / 618 B, 0 non-relocation differences, plus one
superseded 618 B comparison retained only for lineage. The active and superseded
FDEs reuse one compiled body.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction | Registry status |
| --- | ---: | ---: | ---: | --- | --- | --- |
| `0x54c8710..0x54c897a` | 618 | 574 | 12 | first-party | `set_flags`: check and store a token flag map, then call `0x54c64a0` | Active as `node115-fp-i3908-b16-assets-54c8710` |
| `0x54c8980..0x54c8bea` | 618 | 574 | 12 | first-party | `set_flags`: the same, then call `0x54c5f30` | Superseded by canonical `node115-dcopy-54c8980`; no B16 byte credit |

The canonical owner remains in `research/byte-windows/exact-copies-differing-callees.json`,
with evidence in `RE-001-node115-exact-copy-registration/differing.json`. The B16
`windows.json` retains the superseded target/source hashes, relocation pointer and
comparison under `superseded_windows`; verification requires that canonical record
to remain present exactly once with the same extent and hashes. Only the distinct
`0x54c8710` FDE is staged from this packet.

## Observed semantics

Both functions take a result pointer, a state and a 32-byte map by value. Their code is identical except for the function called last.

- The map is a ring of 16-byte entries, or a B-tree when the capacity word is `0x8000000000000000`. Keys are `u64`, values one byte.
- For every entry whose value is 1, the key selects a 0x158-byte token row at `+0xa8` of the state. A missing row panics at `spot_meta.rs:119:33`. If no spot in the row's list has 0 as its second word, the function drops the map and returns code `0xfa`.
- Otherwise the map goes by value, with the state's `+0x3b8`, to the function in GOT slot `0x64e6af8`. Then `0x54c64a0` or `0x54c5f30` is called with the state, and code `0x1a2` is returned, which earlier batches model as `Ok`.

## Modelling assumptions

- The value byte is modelled as an enum with three states. A `bool` gives `cmp byte, 0` instead of the target's `cmp byte, 1`. The number of states is not established.
- The B-tree step `0x5136930` is kept out of line as in batch 14: an `#[inline(never)]` function in crate `one` behind a plain wrapper.
- Crate `l1` uses 2 codegen units here, not 256. With 256, rustc splits the B-tree drop code into pieces small enough for ThinLTO to import. LLVM then sees that the drop does not write to the map argument and removes a reload the target keeps (617 B). With 2 units the drop is one large function and stays external. That the original build groups this code in the same way is an inference.

## Limitations

Relocation targets are not placed: calls, GOT slots, strings, constants and `Location` pointers are masked. The panic locations were read separately from the target. Nothing here was executed from the captured binary.

Attempted, not matched, and not claimed:

- `0x5af1960` and `0x5af1ba0` (566 B each): checks before a spot order that names a user. The best form is 559 B. Only the register spills in the B-tree search loop differ.

## Replay

```sh
p=research/work-items/RE-004-i3908-b16-token-flag-maps
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b16_token_flag_maps_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-19)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. The harness now reports the panic locations node 115 has (l1/src/spot_meta.rs:119:33 and :590:25, in harness l1/src/spot_meta.rs, whose other lines are not recovered). The bodies are unchanged; offline.log holds the audit and the census rebuild.
