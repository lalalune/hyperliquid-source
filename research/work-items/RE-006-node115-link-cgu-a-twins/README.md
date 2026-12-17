# RE-006 node #115: the cgu_a Slab::link twins 0x23cd2d0 / 0x23cd700 (partial, localizes)

- Component: `orderbook` (RE-006). Status: partial localization packet. No bytes matched, no window
  registered, no gate change. **Answered since:** `RE-006-node115-orderbook-link-cgu-a-match`
  matches both cgu_a FDEs (2,122 B). The cause is the event's drop glue, which does not capture its
  argument in cgu_a. The text below is the state before that match.
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: the closure inventory (`RE-006-node115-orderbook-closure`) lists two copies of the slab
  insert-and-link routine, `BookOrders_slab_insert_and_link_cgu_a1/a2` (0x23cd2d0, 0x23cd700, 1,061 B)
  and `_cgu_b1/b2` (0x58df360, 0x58df790, 1,067 B). The cgu_b pair is already byte-matched and
  registered (`node115-re006-obws-58df360`, `-58df790`, from `RE-006-node115-orderbook-ws-thinlto`,
  `harness/l1/src/link.rs`). How far is the unregistered cgu_a pair from that reconstruction?

## Reproduce

```bash
python3 research/work-items/RE-006-node115-link-cgu-a-twins/verify.py
python3 -m unittest tests.test_link_cgu_a_twins_115 -v
bash research/work-items/RE-006-node115-link-cgu-a-twins/variants.sh
python3 research/work-items/RE-006-node115-link-cgu-a-twins/dropglue.py
(cd research/work-items/RE-006-node115-link-cgu-a-twins && sha256sum -c MANIFEST.sha256)
```

`verify.py` is static: it authenticates the target, disassembles the four FDE bodies with capstone,
and compares each cgu_a body with its cgu_b twin twice: "exact" (only rip displacements and branch or
call targets masked) and "structural" (also register names and `rsp` offsets masked). It also scans
`.text` for direct `E8` callers and lists direct callees with their FDE sizes. `variants.sh`
(exploratory, needs `cargo +1.95.0`) rebuilds a scratch copy of the ws-thinlto harness with one change
at a time and prints the structural diff of the best `Slab::link` body. Raw output: `offline.log`.

## Observations (records.json, offline.log)

| cgu_a | cgu_b twin | event size | insns a/b | exact diff lines | structural diff lines | cgu_a caller | cgu_b caller |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| `0x23cd2d0` (1,061 B) | `0x58df360` (1,067 B) | 0x2b8 | 234/236 | 122 | 44 | `0x23ebea0` | `0x5911890` |
| `0x23cd700` (1,061 B) | `0x58df790` (1,067 B) | 0x2c8 | 234/236 | 122 | 44 | `0x23f0a80` | `0x5911b30` |

- Each body has exactly one direct caller. The cgu_a pair is called straight from the two cgu_a
  insert/matching-engine FDEs (`0x23ebea0`, `0x23f0a80`); the cgu_b pair only from the outlined
  ring-append twins `0x5911890`/`0x5911b30`.
- The direct callees differ: cgu_a drops the event through `0x2429fd0`/`0x242b530` (1,197 B) and the
  order through `0x243a3b0` (62 B); cgu_b through `0x5947550`/`0x5948db0` (1,091 B) and `0x5957f70`
  (57 B). The two order-drop bodies test the same `Option<Vec<_>>` capacity niche with different code
  (`neg; jo; jae` against `test; jle`).
- The 44 structural diff lines are register-allocation and landing-pad coalescing only: cgu_b hoists
  `lea rax, [rsi + 0x20]` (the inner order of the `order` argument, dropped on unwind) into the entry
  block and merges both drop pads through one register; cgu_a recomputes `r15 + 0x20` in the pad and
  swaps one pad branch (`je` with a fall-through `lea` against `jne`). Stack slots are permuted.
- Build variants (`variants.sh`, structural lines against 0x23cd2d0 / 0x58df360): baseline harness
  44 / 0 (positive control: the harness reproduces cgu_b); `E::grow` replaced by a direct
  `add_alert` 72 / 8; `E::at(i)` replaced by `Some(i)` 46 / 2; crate-local ThinLTO
  (`lto = false`) 44 / 0; `opt-level = 2` 126 / 84; `opt-level = 2` for the `l1` package only
  44 / 0; `opt-level = 2` for the `bin` package only (the crate that runs the ThinLTO step) 126 / 84; `Slab::link` moved into
  `insert.rs` next to its only caller 44 / 0.
  None closes the cgu_a pair.
- Order drop glue (`dropglue.py`, needs cargo): the unchanged harness emits
  `drop_in_place<Order>` as a 62 B body that relocation-qualifies against the cgu_a callee
  `0x243a3b0` (62 B; two GOTPCREL fields, 8 B masked, not raw-equal). It cannot match the cgu_b
  callee `0x5957f70` (57 B). All four direct `E8` edges (cgu_a link -> `0x243a3b0`, cgu_b link ->
  `0x5957f70`) are confirmed. The same built body also relocation-qualifies against 27 other
  62-byte `.text` FDEs (listed in `offline.log`): shared drop glue for an identical field layout,
  not attributed to this component.

## Inferences

- The cgu_a pair is the same source routine as the matched cgu_b pair (same instruction shapes, same
  event sizes, same slot stride 0x110, same panic/unwind structure), compiled in a different codegen
  context. The different drop-glue bodies point at a different import or attribute context for the
  cgu_a copies rather than different link source.
- Narrowed by `dropglue.py`: the harness profile reproduces the cgu_a drop-glue form, not the
  cgu_b one, while its link body reproduces cgu_b. So the drop-glue difference does not by itself
  identify the cgu_a link context; the harness `Order` type may not be the declaration behind the
  cgu_b `test; jle` form. Per-package `opt-level = 2` changes the link body only when it is applied
  to the crate that runs ThinLTO, and then it moves away from both twins.
- Caller inlining alone is not the cause: inlining the ring-append caller into an outer function in
  the harness left the link body unchanged (exploration, not in variants.sh).

## Unknowns

- Which codegen context gives the cgu_a register allocation. Candidates not yet tried: the cgu_a
  insert FDEs as callers in the same codegen unit; which order declaration yields the 57 B cgu_b
  drop glue `0x5957f70`.
- `0x243a3b0` is not registered here: 62 B is below the 64 B window minimum that the RE-006 census
  packets apply.
- 2 x 1,061 B stay unmatched and unregistered.
