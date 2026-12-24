# RE-011: alloy block header clone, both copies

Task #3918, found while matching the `evm` block clone. Linux x86-64 node #115 only:
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: is the header inside the sealed block alloy's `Header`, and which revision? Yes. The derived
`Clone` of `alloy_consensus::Header` 2.1.1 gives both node copies.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x232a940..0x232ae65` | 1,317 | 1,309 | 2 | 0 |
| `0x5b550b0..0x5b555d5` | 1,317 | 1,311 | 2 | 0 |

This is dependency code. Both windows are registered under `foundation` with dependency
`vendored-crates` and add nothing to first-party `evm` coverage.

## Observed in the target

- The header is 0x300 bytes with eight optional fields: tags at +0x0, +0x10, +0x20, +0x30 (integers)
  and +0x27c, +0x29d, +0x2be, +0x2df (32-byte hashes).
- The registered sealed block clones call one copy each: `0x2384b87` calls `0x232a940`, `0x5ba7416`
  calls `0x5b550b0`.

## Inferred

- The eighth hash and integer are `block_access_list_hash` and `slot_number`, so the node's header has
  both of those fields. The names come from the vendored crate. Clone code does not show them.
- An equal clone does not prove the exact crate version. Other versions with the same fields would give
  the same code.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 16 codegen units for the harness crate.
`alloy-consensus` 2.1.1 and its dependencies come from the vendored trees; the lockfile has no registry
entries. Three users keep the clone out of line; one of them has to be `Vec<Header>::clone`, since a
trial build without it gave 1,320 bytes. The compared build uses an allocator shim with undefined `_rjem_*` symbols and no linker; the
`run` feature links the same source with the system allocator.

```bash
python3 research/work-items/RE-011-node115-alloy-header-clone/verify.py --rebuild
python3 -m unittest tests.test_alloy_header_clone_115
```

## Checks and limits

- Two complete `.eh_frame` FDEs. Every byte outside relocations is equal.
- The only relocated operand is the `memcpy` slot, checked by its imported name.
- 256 executed clones equal their source, one for each combination of the eight optional fields. No
  node code was executed.
- Six negative controls are rejected.
- Not compared: unwind data and the final linked placement.
