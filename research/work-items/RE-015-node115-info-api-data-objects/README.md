# RE-015 node #115 info-api: data objects of the module and who still reaches them

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue: #3921 (data, vtables and jump tables of the identity gate). Static reading only; the captured binary is not executed.
Status: inventory. It registers no window and changes no gate. It checks three request tables against the values a harness source implies (no compiled-object comparison).

`objects.py` takes every object of `.rodata`, `.data.rel.ro` and `.data` whose owner list in
`research/work-items/RE-002-node115-data-objects/objects.tsv.xz` names info-api (alone or with other owners), keeps its
size, kind and the equal bytes RE-002 measured, and lists the functions whose code reaches it: every FDE with a RIP-relative
operand (ModRM mod 00, rm 101, disp32 last in the instruction) that lands inside the object. Each such FDE is marked with
the component of the node115 window registered at its start, if any (windows in `research/byte-windows.json` and in its shards). Output: `observations.json`; log: `offline.log`.

## Observations

- 623 objects, 18,757 bytes; 6,461 bytes equal to a build in RE-002; 15,206 bytes owned by info-api alone.
- 8,951 unequal bytes sit in objects whose every code user has a registered window on main at cc5c7fb130 plus the local info-api owner commit (no new windows) (registry state of this run).
- 572 unequal bytes are jump tables that two info packets already check (below).
- 2,546 unequal bytes have no RIP-relative code user (reached through other data, for example vtables).

| Kind | Objects | Bytes | Equal | info-api only | Unequal, all code users registered |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rust vtable | 160 | 5,128 | 1,312 | 3,688 | 3,688 |
| text, referenced | 202 | 4,693 | 1,933 | 4,427 | 1,233 |
| jump table | 81 | 2,464 | 820 | 2,464 | 1,644 |
| text, length from a slice | 78 | 1,304 | 900 | 235 | 42 |
| string slices | 10 | 1,168 | 880 | 1,168 | 288 |
| binary data, referenced | 2 | 880 | 0 | 880 | 880 |
| panic location | 36 | 864 | 0 | 720 | 720 |
| plain words, type undecided | 7 | 672 | 0 | 672 | 0 |
| constant loaded by code | 37 | 592 | 496 | 480 | 16 |
| string pointer table | 1 | 440 | 0 | 440 | 440 |
| powers of ten, f64 | 2 | 400 | 0 | 0 | 0 |
| function pointer table | 4 | 128 | 120 | 8 | 0 |
| zero words after a record | 3 | 24 | 0 | 24 | 0 |

Unregistered functions that reach the most unequal info-api object bytes:

| FDE | bytes | unequal object bytes reached |
| --- | ---: | ---: |
| `0x545fa30` | 3,826 | 264 |
| `0x5180e40` | 3,935 | 248 |
| `0x5182b60` | 1,202 | 248 |
| `0x51f9c70` | 2,858 | 248 |
| `0x51fb4a0` | 2,408 | 248 |
| `0x55bd810` | 2,225 | 248 |
| `0x55be0d0` | 2,225 | 248 |
| `0x5a22c10` | 736 | 248 |

- Source-implied tables (2026-12-23): the request name length table `0x641928`, the base weight table `0x618238` and the
  name pointer table `0x6460d58` (55 entries each, 1,320 B) are exactly the values that the batch-9 harness request list
  (`RE-015-node115-info-api-identity-batch-9/harness/myinner/src/request.rs`) implies: lengths and weights as u64 words,
  and 55 `.rela.dyn` relocations whose targets hold the strings `InfoRequest::<Variant>` (the pointer words are zero in
  the file). `objects.py --source` with one weight or one name changed rejects them (offline.log). This is content
  implied by source, not a comparison with a compiled object, so it is kept apart from the RE-002 `equal
  ` count (summary key `unequal_bytes_source_implied = 1320`).

- Vtable slots (2026-12-23, `vtable_slots` in observations.json): the 160 info-api Rust vtables (5,128 B) hold 278
  `.rela.dyn` pointer slots and 363 plain words. 276 pointer slots point at the start of a registered window, 1 at an
  unmatched same-extent candidate (`0x29624c0`, vtable `0x64411d8`) and 1 at an unregistered function (`0x2cfe100`, vtable
  `0x6450450`, the vtable-slot row of the mapped inventory). The plain words are 43 null drop slots (+0x0), 160 sizes (+0x8)
  and 160 alignments (+0x10). A bound pointer slot is a relocation that lands on a compared function, not a compared data
  byte; the sizes and alignments need the rebuilt types and are not shown equal here.

## Harness rerun (2026-12-23, `harness_rerun.py`)

RE-002 compared only 27 harnesses, none of them an info-api batch. `harness_rerun.py --build` runs the unchanged
RE-002 `build.py` (rebuild for x86_64-unknown-linux-gnu, then `compare.py`) on four info-api harnesses: identity batch 11,
JSON responses wave 4 and wave 5, and identity batch 10. Batch 10 does not build under `build.py` (the vendored `http`
crate fails to compile, offline.log), so it is left out. `--collect` keeps every info-api object whose exact extent a
build gives the verdict `equal` or `callee` (`harness_rerun.json`, with the compiled object normalised as `compare.py`
does: pointer words zero). The default mode needs no build: for each object without PC-relative cells it zeroes the
`.rela.dyn` words in the node bytes, compares the SHA-256 with the compiled one, and checks that every vtable slot names
a registered window start. A copy with one changed hash (vtable `0x6441a28`) is rejected (offline.log).

Observed (all exact extents, objects RE-002 did not count equal):

| Kind | Objects | Bytes | Verdict | Build |
| --- | ---: | ---: | --- | --- |
| Rust vtable (boxed query futures of the service body) | 48 | 1,536 | callee differs | batch 11 |
| Rust vtable `0x6461528` (null drop, size 0, align 1) | 1 | 32 | equal | wave 4 |
| constant loaded by code | 3 | 48 | equal | batch 11, wave 4 |
| text, referenced (`outcome_meta_read`, `false`, `]`, `size overflows MAX_SIZE`) | 4 | 46 | equal | batch 11, wave 4, wave 5 |
| panic location `0x64614b0` (z_vendor `http-0.2.12/src/header/map.rs` 1228:35) | 1 | 24 | equal | wave 4 |

- 150 bytes in 9 objects are newly equal to a build. The panic location is vendored `http` code, a dependency object
  that RE-002 also lists under info-api; it is not first-party data.
- The 48 vtables are equal in their 768 plain bytes (the size and alignment words of the 48 boxed futures, which
  batch 11's own `verify.py` also checks), and all 96 pointer slots name registered window starts. The verdict stays
  `callee differs`: the functions the compiled slots name differ from the node functions there, because batch 11
  builds the query futures as stand-ins. They are not counted as equal.
- 12 objects that the rerun also finds equal (4 jump tables, 3 function pointer tables, 1 text) were already equal in RE-002.

Inference: with the 150 bytes, 7,183 of 18,757 bytes are shown equal and 1,320 are source-implied. Unknown: whether the
48 vtables become equal with a build that compiles the real query futures; batch 10's vtables need a build that compiles.

## Inferences

- The equal counts come from the RE-002 run at registry commit `b4586c2bbd`. Objects whose code users
  were registered after that run are not re-compared here, so the unequal bytes with all code users registered are an upper
  bound on what a data re-comparison of the existing info-api builds could close; they do not need new function matches.
- None of the 36 panic Locations is equal. A Location holds the source path, line and column, so it can only be equal
  to a build compiled at the path `info_server/src/...` with the same line numbers; no harness does that yet.
- With the 572 jump-table bytes above, 7,033 of 18,757 bytes are shown equal; another 1,320 bytes are source-implied (above), together 8,353. The data side of the identity gate is not met: 10,404 of 18,757 bytes are neither.

## Unknowns

- Whether the objects with all code users registered are equal (needs the RE-002 comparison rerun on the current registry).
- The owners of the unregistered code users at `0x5xxxxxx`; nearly all of their unequal objects are shared with assets, risk or vaults (panic Locations and f64 powers of ten); one is an info-api-only panic Location.
- Objects reached only through data pointers are not followed here.
- Other info packets check data in their own verify.py that is not re-derived here, for example
  `RE-015-node115-info-api-identity-batch-9/verify.py` (the request name tables `0x641928` and `0x6460d58`, 880 B,
  and the jump tables `0x615c74` and `0x5f3174`). The unequal counts above are therefore upper bounds.
