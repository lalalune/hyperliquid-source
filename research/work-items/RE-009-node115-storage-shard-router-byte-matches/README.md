# RE-009 • All six `db_hub.rs:51` shard routers from one Rust generic

- Component: `storage` (Issue #3910)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Compiler: rustc 1.95.0 (59807616e), opt-level 3, ThinLTO, overflow checks,
  tikv-jemallocator 0.6.0
- Question: which source shape produces the six 1,056-byte route constructors?

This answers the open question in
[the table constructor packet](../RE-009-node115-db-hub-table-constructor/README.md)
(0 of 6 matched) and the extent gap in
[the construction packet](../RE-009-node115-db-router-construction/README.md)
(967 versus 1,056 bytes). Both remain as negative results.

## Result

`route<N>` in [router.rs](router.rs) compiles to four 1,056-byte functions, one
per tree entry width. Each equals its target FDE at every byte outside 37
four-byte PC32, PLT32 and GOTPCREL fields taken from the object's relocations.

| Target | Tree entry bytes | Raw equal | Differences outside relocations |
| --- | ---: | ---: | ---: |
| 0x3d4c7c0..0x3d4cbe0 | 48 | 912 | 0 |
| 0x3d4cbe0..0x3d4d000 | 36 | 912 | 0 |
| 0x3d4d000..0x3d4d420 | 72 | 912 | 0 |
| 0x57c58d0..0x57c5cf0 | 48 | 942 | 0 |
| 0x57c5cf0..0x57c6110 | 32 | 942 | 0 |
| 0x57c6110..0x57c6530 | 48 | 942 | 0 |
| Total, 6,336 bytes | | 5,562 | 0 |

The rebuilt instantiations are paired with targets by the leaf layout of the
tree destructor each one calls on unwind, not by address order.

## Observations

Each row changes one property of the final source and rebuilds it. The
baseline keeps three copies of the lazy build-mode load, as the target does.

| Change | Function bytes | Frame |
| --- | ---: | ---: |
| None | 1056 | 0x1b8 |
| `_` arm instead of listing the three EVM state kinds | 1032 | 0x1b8 |
| Build-mode check repeated in each shard arm | 966 | 0x1b8 |
| Writer bound to a local before the struct literal | 947 | 0x168 |
| Accessors in access.rs marked `#[inline(always)]` | 952 | 0x1c8 |
| Tree destructor with no second caller | 1025 | 0x1b8 |
| One codegen unit instead of the default 16 | 1056 | 0x1b8 |

So the match needs an exhaustive kind match followed by one check, fields
built inside the returned literal, accessors that stay calls until ThinLTO,
and a shared tree destructor. It does not depend on the codegen unit count:
both settings gave identical bodies.

## Inference and limits

- These properties are sufficient. They are not shown to be unique, and the
  original build may reach the same state differently. The names
  `force_build_mode`, `writers_disabled` and `prefix` are inferred.
- `discard` in router.rs is a fixture that supplies the second destructor
  caller. It does not identify the target's other callers.
- Key and value types of the tree stay unknown. The arrays only witness the
  entry width.
- Relocated fields are not raw equal. Every destination is checked, but the
  panic location in the source names router.rs rather than db_hub.rs:51:18.
  That location and the lazy-cell vtables are bound by address, not content.
- The writer callees 0x1546700 and 0x1546000 are separate, still unmatched
  functions. Unwind tables, linked placement and whole-ELF identity are open.

With these six, 11 of the 21 mapped db/src FDEs (12,373 of 32,810 bytes) have
relocation-qualified windows. No gate changes: `identity` stays false.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0. `check.sh` builds offline from the
lockfile, runs only the new synthetic fixture, and compares the objects.

```sh
p=research/work-items/RE-009-node115-storage-shard-router-byte-matches
python3 -B $p/verify_router.py        # offline replay of the stored bodies
bash $p/check.sh                      # rebuild, fixture and extraction
python3 -m unittest tests.test_storage_shard_router_115 -v
```

Proof of change: The fixture checks all 29 kinds for four tree widths under
four configuration profiles. The verifier rejects a one-bit change at each of
the 908 unmasked positions in every body, plus changed extents, missing or
added masks, exchanged writer symbols and a wrong tree width (5,484 cases).

Runtime logs: [validation.txt](validation.txt). No captured code was executed.
