# RE-011: two sealed block clones with the header inlined

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: are `0x2a1ec90` and `0x430aad0` further copies of the sealed block clone `0x2384b20`
(`RE-011-node115-evm-sealed-block-clone`), with alloy's header clone inlined? Yes, both. One derived
source gives both bodies; only the codegen-unit layout around it differs.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x2a1ec90..0x2a1f3a8` | 1,816 | 1,764 | 13 | 0 |
| `0x430aad0..0x430b287` | 1,975 | 1,923 | 13 | 0 |

This is dependency code: the windows are registered under `evm` with dependency `vendored-crates`,
like `0x2384b20`, and add nothing to first-party coverage.

## Observed in the target

- The value is 0x378 bytes: header at +0, hash cell at +0x300 (2 means set, hash at +0x309),
  transactions at +0x330, ommers at +0x348, optional withdrawals at +0x360 (48-byte rows).
- `0x2a1ec90` calls the `Vec` clones `0x2322710` and `0x2322f80`, like `0x2384b20`. `0x430aad0` calls
  `0x3da0cd0` and `0x3da2320` (`RE-011-evm-block-vectors-3da0cd0`).
- `0x2a1ec90` has three direct calls, all in `0x29a6b90`, which is not matched. `0x430aad0` has two:
  `0x42127a2` and `0x4212b6d`, in the block writers `0x4212780` and `0x4212b50`.
- `0x430aad0` stores the header fields in the same order as the standalone header clone `0x232a940`.
  `0x2a1ec90` stores them in memory order.

## Inferred

- The header is `alloy_consensus::Header`; the vendored 2.1.1 derive gives the inlined part. A local
  copy of the struct gives the same code, so this does not prove the crate version.
- In `0x430aad0` the header clone was inlined only at link time. The rebuild gets there with a second
  user of the header clone that is dead by then (`dead_header`, named from `src/late.rs`).
- In `0x2a1ec90` the withdrawals copy has no capacity overflow check. The rebuild gives this when
  `Vec::with_capacity` is in another codegen unit (`src/ballast.rs`).
- Those two helpers only arrange units and are not compared. They show one way to reach each form, not
  what else is in the node's units.
- `Tx` is opaque. Only its size, alignment and one `Bytes` field are modelled, and the place of that
  field is an assumption. Rust names follow reth and are not proven.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 2 codegen units for the harness crate. The
default build gives `0x2a1ec90`, the `late_header` feature `0x430aad0`. All dependencies come from
vendored trees; the lockfile has no registry entries. The compared builds use an allocator shim with
undefined `_rjem_*` symbols and no linker; the `run` feature links the same source with the system
allocator.

```bash
python3 research/work-items/RE-011-node115-evm-block-clone-inline-header/verify.py --rebuild
python3 -m unittest tests.test_evm_block_clone_inline_header_115
```

## Checks and limits

- Two complete `.eh_frame` FDEs. Every byte outside relocations is equal.
- Nine operands per body bind to distinct target addresses. The slots are checked with their RELATIVE
  values, and the `memcpy` slot by its imported name.
- 36 executed clones equal their source: 18 in each build (hash set or empty, three list lengths,
  three withdrawal states). No node code was executed.
- Seven negative controls are rejected for each body.
- Not compared: unwind data, LSDA and the final linked placement.
