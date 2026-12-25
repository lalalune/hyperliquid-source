# RE-001 #3914: how close does a plain Rust rebuild of the Hyperliquidity seed check 0x38bc000 get?

Result: **not identical**. The probe is 2,706 bytes / 588 instructions against 2,705 / 589; 570 of the 589 target
instructions are equal in order. Three independent differences remain, all located below. No byte window is
registered and no gate is requested.

- Component ID: `l1-shared`
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: written on `38046214e1`; semantics from the packet
  `exchange-hyperliquidity-seed-115`; no reference source was copied
- Claim status: observation (extent, comparison, instruction runs checked by `verify.py`); inference (source shapes);
  unresolved (the three differences, and the reason for the branch weight described below)
- Scope included: the body at `0x38bc000..0x38bca91` (one FDE). Excluded: its callees (stand-ins with the same
  signatures), relocation targets, the landing-pad table and the vtable/data cells it refers to

## Reproduce

From the repository root, with rustc 1.95.0, `capstone` and `pyelftools`; nothing from the node is executed:

```
python3 research/work-items/RE-001-i3914-hyperliquidity-seed-probe-38bc000/verify.py
python3 research/work-items/RE-001-i3914-hyperliquidity-seed-probe-38bc000/verify.py --rebuild work/seed-probe
(cd research/work-items/RE-001-i3914-hyperliquidity-seed-probe-38bc000 && sha256sum -c MANIFEST.sha256)
```

`--rebuild` runs `build.sh` (release, 16 codegen units, ThinLTO, overflow checks, **no** `-Cllvm-args`) and requires the
result to equal `probe.bin` byte for byte. Coordinates below are offsets from `0x38bc000`.

## Evidence

`records.json` holds the extent, body hashes and every differing instruction group. Only branch targets, direct callee
displacements and RIP displacements are masked; registers, stack slots and immediates are compared. An indirect call
through the GOT and a direct call are kept distinct.

Target facts that fix the source shape (instruction runs asserted by `verify.py`):

| offset | observation | what it needs in Rust (inference) |
| --- | --- | --- |
| `+0x11` | `spot` is loaded and stored before `start_px` and `sz` are loaded; `sz`, `seeded` follow the same pattern | the request fields are bound one after another, `spot` first |
| `+0x5f7` | `seto; not; cmp; setb; test; jne` | first order value test as `checked_mul(..).map_or(false, \|x\| x < 1_000_000)`; `is_some_and` gives `setae; or; je` |
| `+0x695` | replaced value: `cap < MIN + 2`, then `cap == 0`, as two tests | `insert` returns `Option<Option<Range>>` and the B-tree code is in another codegen unit |
| `+0x7c2..` | the two-element price loop stays a loop with the token bound tested inside | the token accessor lives in the module of the metadata type, so it is only inlined after the loop passes |

## Remaining differences

| # | target | probe | reading |
| --- | --- | --- | --- |
| 1 | `+0x8d2`: the "order value" refusal and shared range drop sit after the price loop | same 11 instructions at `+0x74c`, before it | block placement only |
| 2 | `+0x811`: `lea rax, [rcx+rax*8]`, then both band limits read through `rax`; low limit kept in `rbp` | both limits read with full addressing, high limit in `rbp` | the only difference in instruction selection; also explains `+0x87e` |
| 3 | `+0xa33`: the saturated product block follows the token `unwrap` panic | precedes it | block placement only |

One hint in the probe is **not** established by the target: the market-cap refusal goes through a `#[cold]` constructor.
It raises the estimated frequency of the loop, and with it every register and stack slot outside difference 2 agrees.
Without it the same source gives 468 equal instructions. Differences 1 and 3 have the same nature, so the node very
probably has some other branch weight here that this packet does not identify.

Tried and rejected during this work (one-off measurements, not re-run by `verify.py`): `#[cold]` on the argument getter
(405 equal), on the "price too small" refusal (543) and on the "order value" refusal (579 equal instructions, but that
block is then duplicated at the end and the body is 2,730 bytes); the per-price check as its own function or closure
(at most 406; 521 when forced inline, on a slightly earlier source); the band test in another codegen unit (at most 471,
the loop is unrolled); limits as tuple, array, struct or `Range` (no change); `-likely-branch-weight=500` (455 against 467
for the source it was tried on). `-unroll-threshold=50` helped early sources that this one replaces; it is not used and was
not measured on the final source. These scores come from sources that differ in small ways, so compare them only roughly.

## Implementation and comparison

`seed.rs` is a comparison probe with stand-in callees, not product code; the Rust model of the behaviour remains
`src/l1-shared/src/hyperliquidity.rs::validate_hyperliquidity_seed`, which this packet does not change. Relocation,
helper, data and unwind closure were not compared. Controls in `verify.py`: a one-bit edit of an immediate and a
shortened extent must both change the comparison.

## Results and limitations

- 570 / 589 target instructions equal in order; 19 unmatched, in 6 groups that come from the 3 differences above.
- The instruction score is a distance, not a coverage figure: none of the 2,705 bytes counts as matched.
- `l1-shared` identity stays open.

Next question: which source form lets the band limits be loaded in a block after the price test (difference 2)? The
element pointer must then cross a block boundary before instruction selection.
