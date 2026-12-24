# RE-011: clone of a sealed block

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source shape gives the block clone `0x2384b20`? It is the same type as the clone
`0x5ba73c0` in `RE-001-node115-reth-block-clone`: cached hash and header, then transactions, ommers
and optional withdrawals.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x2384b20..0x2384cfa` | 474 | 426 | 12 | 0 |

This is dependency code: the window is registered under `evm` with dependency `vendored-crates`, like
`0x5ba73c0`, and adds nothing to first-party coverage.

## Observed in the target

- The value is 0x378 bytes. The header is at +0, the hash cell at +0x300 (2 means set, hash at
  +0x309), transactions at +0x330, ommers at +0x348 and optional withdrawals at +0x360.
- Withdrawals are 48-byte rows copied with one `memcpy`.
- The header clone `0x232a940` is a separate call, matched in `RE-011-node115-alloy-header-clone`.
- The two direct calls come from the block serializers `0x22eb000` and `0x22eb100`.

## Inferred

- The cloned hash is written to its final place before the header is cloned; `0x5ba73c0` writes it
  afterwards. The rebuild gives this order only when `OnceCell::clone` is in another codegen unit, so
  that it is still a call when the block clone is first optimized. `src/ballast.rs` arranges that and
  is not compared.
- `Header` and `Tx` are opaque. Only size, alignment and one `Bytes` field are modelled, and the
  place of that field in `Tx` is an assumption. Rust names follow reth and are not proven.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 2 codegen units for the harness crate.
`bytes` 1.11.1 and `once_cell` 1.21.4 come from the vendored copies. The lockfile has no registry
entries. The compared build uses an allocator shim with undefined `_rjem_*` symbols and no linker;
the `run` feature links the same source with the system allocator.

```bash
python3 research/work-items/RE-011-node115-evm-sealed-block-clone/verify.py --rebuild
python3 -m unittest tests.test_evm_sealed_block_clone_115
```

## Checks and limits

- Complete `.eh_frame` FDE. Every byte outside relocations is equal.
- Ten operands bind to distinct target addresses. The slots are checked with their RELATIVE values,
  and the `memcpy` slot by its imported name.
- 18 executed clones equal their source (hash set or empty, three list lengths, three withdrawal
  states). No node code was executed.
- Seven negative controls are rejected.
- Not compared: unwind data, LSDA and the final linked placement.
