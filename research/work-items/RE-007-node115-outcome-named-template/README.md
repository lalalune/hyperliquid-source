## RE-007 #3920 · Named outcome template check (0x448e650), rebuilt from source

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static ELF virtual addresses, exclusive ends.
The captured program was never run.

- **Component**: `exchange`. The function was on the dex-registry-p02 part list of issue #3920 (address proximity only).
  It is reached only through GOT slot `0x64e7dd8`, from call sites at `0x2c5b0da` (FDE `0x2c59960`), `0x55d160a`
  (FDE `0x55cfe90`), `0x55d376a` (FDE `0x55d1ff0`) and `0x37c1777` (FDE `0x37c16f0`). The first three FDEs are
  `component:exchange` with rule `own-location` in RE-001-node115-function-owners (`owners.tsv.gz`); the fourth is
  `unknown` there. Its strings and callees are those of the outcome-deploy code that
  RE-007-i3916-outcome-name-templates files under `exchange` (`expand` 0x4491460 is a direct callee).
- **Claim** (observation, [offline.log](offline.log)): the complete .eh_frame FDE `0x448e650..0x448e890` (576 B)
  compares relocation-qualified with one Rust 1.95.0 build of [tpl.rs](tpl.rs) + [main.rs](main.rs):
  536/576 bytes raw-equal, 528/528 equal outside 12 relocation fields, every field bound to its checked #115
  destination (table below). Two clean builds are identical; ten corruptions are rejected. One new window.
- Names of types, fields and the two stand-in callees are inferences. No gate is flipped.

## What the body does (observed)

`fn(map: &L1Map<String, Template>, args: &Args, question: &String, x) -> Result<Built, Error>`; the error is a
0x70-byte, 16-byte-aligned u16-tagged enum whose free tag `0x1a2` is `Ok`, and tag `0x191` carries a `&'static str`.

1. `map.get(&args.id)` (L1Map inlined: Small = `VecDeque` binary search `0x455c510`, Large = `search_tree`
   `0x35bee20`). The miss error `Msg("invalid template id")` is built eagerly (`ok_or`): on a hit it is dropped by
   the out-of-line drop glue `0x44e0810`.
2. The template parent (an enum at `+0x50`; niche value `i64::MIN + 1` = the variant holding a `String` at
   `+0x58`) must be that variant with a string equal to `question` (length, then `bcmp`), else
   `Msg("named outcome template does not have the question template as parent")`.
3. `0x4491d50(template, &args.vars, x)?`, then `expand(&template.name, &args.vars)` (`0x4491460`); the expanded
   name is freed and must be at most 25 bytes, else `Msg("name too long")`.
4. `Ok(0x44917e0(args, &args.vars))`, written into the result at `+8`.

## Build (recipe)

The crate is the cargo harness of RE-001-i3920-dexreg-user-flags (same `DexError` model, real
`src/node115-base` `L1Map` as a dependency crate, vendored jemalloc, opt-level 3, overflow checks, ThinLTO) with
`codegen-units = 16`. Facts that decide the bytes, each tied to the target:

- the error type is 0x70 bytes with 16-byte alignment (a `u128` payload): the target copies it with `movaps`;
- the length test is written `if len <= 25 { Ok(..) } else { Err(..) }`, which gives the target block order;
- `L1Map` comes from the separate `node115-base` crate, as in the node, so `get` is inlined and both searches stay
  out of line.

`check` (`0x4491d50`, 4.5 KB) and `build` (`0x44917e0`) are opaque `inline(never)` stand-ins with the observed
calling convention; they are not rebuilt. `expand` and its string map are copied from
RE-007-i3916-outcome-name-templates. Other probe builds (other codegen-unit counts, error layouts, forms of the
length test) are not part of this evidence and are not logged.

## Relocation destinations

| Object offset | Source symbol | node #115 destination (checked) |
| ---: | --- | --- |
| 64 | `NodeRef<Immut, String, Template, LeafOrInternal>::search_tree::<String>` | direct call to FDE 0x35bee20..0x35bef2b |
| 101 | `VecDeque<(String, Template)>::binary_search_by::<L1Map::get::{closure#0}>` | direct call to FDE 0x455c510..0x455c7d0 |
| 171, 352 | string literal `invalid template id` | string 0x7d06af |
| 199 | `drop_in_place::<DexError>` | direct call to FDE 0x44e0810..0x44e0b5a |
| 234 | `bcmp` | GOT 0x64df9f8 -> GLOB_DAT bcmp |
| 254 | string literal `named outcome template does not have the question template as parent` | string 0x7d2598 |
| 395 | `check` (stand-in) | direct call to FDE 0x4491d50..0x4492f07 |
| 422 | `expand` | direct call to FDE 0x4491460..0x44917d5 |
| 449 | `_rjem_sdallocx` | GOT 0x64df4a0 -> RELATIVE 0x635de30 (FDE start) |
| 470 | `build` (stand-in) | direct call to FDE 0x44917e0..0x4491bdd |
| 555 | string literal `name too long` | string 0x7d26d2 |

## Limits

- Only this body is claimed. The callees, callers and data are not.
- The template layout (name `String` at `+0`, parent enum at `+0x50`, 0x80 bytes) and the argument record (id `String`
  at `+0`, variables at `+0x18`) are modelled with `repr(C)` stand-ins.
- Sibling bodies of the same family (0x448df70, 0x448e3b0, 0x448e890, 0x448ec10; together with this one they are the
  only callers of the two search instances) are not matched here.

## Reproduce

```sh
d=research/work-items/RE-007-node115-outcome-named-template
python3 -B "$d/verify.py"
python3 tools/run_tests.py --only tests/test_outcome_named_template_115.py
sha256sum -c "$d/MANIFEST.sha256"
```

`verify.py` runs two clean builds, compares, runs the controls and checks body.bin and records.json.
`offline.log` is the raw output of `python3 -Bu "$d/verify.py" > "$d/offline.log" 2>&1; echo "rc=$?" >> "$d/offline.log"`.
