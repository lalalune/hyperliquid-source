# RE-001: node #115 residual FDE extents reproduced by the Wave 3 serde harness

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (read as data, never executed)
- Input ledger: `research/work-items/RE-001-node115-fde-residual-ledger/residual.tsv` (registry commit 6c7957404)
- Harness: `research/work-items/RE-001-node115-first-party-serde-wave3-census/harness_main` (unchanged; Cargo.lock digest in `records.json`)
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), `cargo +1.95.0 build --release --locked`, `RUSTFLAGS="-C save-temps"`
- Issue: #3929 (function map). No gate changes.

## Result

One new window, `node115-fp-serde3r-constants-14be160`: `0x14be160..0x14be627` (1,223 B).
It is relocation-qualified, not raw-equal.

| Extent | Bytes | Harness function | Relocations |
| --- | ---: | --- | --- |
| `0x14be160` | 1,223 | `<EnumFam43 as Deserialize>::deserialize::__Visitor::visit_enum` (AwsName, 79 variants) | PLT32 call to `rmp_serde::decode::Deserializer::any_inner` at `0x14b3080`, which is registered as `node115-rmp-anyinner-14b3080`. A PC32 reference to a 79-entry jump table at `.rodata 0x463f48`, reproduced entry by entry |

## Method

`census.py --write DEPS` takes every harness visitor function (`visit_*` symbols of the
`*FamN` families) and compares it with every ledger residual extent of the same length.
It uses `tools/byte_progress.compare`. An extent is admitted only when all of these hold:

- the comparison is relocation-qualified, with no relaxations;
- every candidate symbol belongs to families whose metadata names one component;
- the extent does not overlap any registered window;
- every named relocation is a PLT32 call to the start of a registered window;
- every `.rodata` section relocation is a jump table whose relative entries
  (`S + A - P`) match #115 at the resolved table address.

Any other relocation rejects the extent.
Without `--write`, the script re-checks the committed `records.json` and `bodies.bin`
against the ELF and the current registry.

The objects have more than 65,280 sections. pyelftools leaves `SHN_XINDEX` symbols
unresolved, so the script resolves them through `.symtab_shndx`.

## Observations

- 135 residual extents relocation-qualify against a harness visitor but are rejected.
  The reasons are recorded in `records.json` under `rejected`:
  - 104 are identical bodies that families of more than one component produce, so their owner stays ambiguous.
  - 30 call or reference something that is not a registered window start, such as
    `drop_in_place<Content>`, `.data.rel.ro` anonymous constants or local helpers.
  - 1 is `0x14be630` (2,800 B, the second AwsName `visit_enum`).
- `0x14be630` makes 79 calls into `rmp_serde::VariantAccess::unit_variant`.
  That callee is 127 B at `0x14ceae0` in #115 and 115 B in the harness, so its call target is not established.

## Inferences

- `0x14be160` and `0x14be630` are the two `rmp_serde` monomorphisations of the derived
  AwsName `visit_enum`. Each decodes the variant with `any_inner` (tag 9) and then
  dispatches through a 79-entry jump table. This is consistent with the
  `global_constants::AwsName` table already recorded by RE-015.

## Unknowns

- Which reader type `R` gives the 127-byte `unit_variant` at `0x14ceae0`.
  Until that callee is matched or registered, `0x14be630` stays uncompared.
- The owners of the 104 ambiguous bodies. Resolving them needs #115 caller or data
  evidence, not the harness family name.

## Reproduce

```sh
cp -r research/work-items/RE-001-node115-first-party-serde-wave3-census/harness_main /tmp/w3
(cd /tmp/w3 && RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked)
python3 research/work-items/RE-001-node115-serde-w3-residual-visitors/census.py --write /tmp/w3/target/release/deps
python3 research/work-items/RE-001-node115-serde-w3-residual-visitors/census.py
python3 -m pytest -q tests/test_serde_w3_residual_visitors_115.py
```
