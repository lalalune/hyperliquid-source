# RE-008: second VecDeque certificate-row encoder shape (partial; localizes, no match)

Component consensus, issue 3926 (identity gate, measured denominator). Linux x86-64 node 115,
`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and rustc builds of independent source only. Nothing captured is executed.

## Question

Four FDEs next to the registered certificate-queue writers are not registered as windows:
0x5827930, 0x5827ae0 (421 B each) and 0x5827760, 0x5827110 (461 B each). What are they, and can the
existing writer-depth source reproduce them?

## Reproduce

```sh
python3 -B research/work-items/RE-008-node115-certificate-pair-deque-encoders/probe.py --sweep
```

Needs rustc 1.95.0 (with `RUSTC_BOOTSTRAP` for `-Z` flags, set by the script), GNU objdump and nm.
The build input is the writer-depth harness ([write.rs](../RE-008-node115-consensus-signing-bindings/write.rs),
[writers.rs](../RE-008-node115-consensus-writer-depth/writers.rs),
[queues.rs](../RE-008-node115-consensus-writer-depth/queues.rs)) plus [variants.rs](variants.rs) or [civil.rs](civil.rs), compiled with
the flags of [replay.py](../RE-008-node115-consensus-writer-depth/replay.py) queue mode. The full output is
[offline.log](offline.log).

## Observations (offline.log)

1. Extents from .eh_frame pc_range: 0x5827930..0x5827ad5 and 0x5827ae0..0x5827c85 (421 B);
   0x5827760..0x582792d and 0x5827110..0x58272dd (461 B). None of the four is in the byte registry. The registered
   neighbours are qc_count 0x58275b0 (421 B) and qc_buffer 0x58265d0 (461 B).
2. Each pair is identical after normalizing RIP displacements and relative branch targets
   (0x5827930 = 0x5827ae0, 0x5827760 = 0x5827110). They are two monomorphs per writer with one body.
3. Their external call targets equal those of the registered writers: count shape calls 0x5822b90 (varint count),
   0x5967f70 (owned Signature counter) and 0x64df520 (overflow panic); buffer shape calls 0x5822910, 0x59681d0
   and 0x5963a10. Element stride is 96 B, the address count step is 20 B, and the signature is read at row +0x18,
   the same row layout as `([u8; 20], Signature)` in queues.rs.
4. The only direct references come from two small unregistered encoders: 0x5ab7ae0 (184 B) calls 0x5822370
   (32-byte field), then for each of two fields either 0x51ff060 (tree form) or 0x5827930 / 0x5827ae0 (deque form),
   selected by a 0x8000000000000000 niche tag. 0x5ab7ba0 (188 B) does the same with 0x5822260, 0x51ffaa0 and
   0x5827760 / 0x5827110. These two are reached from 0x58200f0 and 0x5820410.
5. The registered source reproduces the registered writers (0.9825 count, 0.9760 buffer, normalized
   instruction ratio), but gives 0.6987 and 0.7092 against the new pair. The difference is in the
   two-slice deque iteration loop (register roles and rotation of the slice cursors), not in the row encode.

## Experiments (all in offline.log, negative results included)

Normalized instruction-sequence ratio against the new shape / against the registered shape:

| Source formulation (seed 10, cg1, lto off) | count | buffer |
| --- | --- | --- |
| queues.rs `VecDeque<Signed>` (registered) | 0.6987 / 0.9825 | 0.7092 / 0.9760 |
| while-let loop over newtype element | 0.7217 / 0.8297 | 0.7381 / 0.8287 |
| try_for_each over newtype element | 0.2598 / 0.2688 | 0.3517 / 0.3529 |
| generic wrapper over the tuple | 0.6550 / 0.9298 | 0.6693 / 0.9280 |
| generic wrapper over concrete struct, signature at +0 | 0.8870 / 0.6114 | 0.7984 / 0.5476 |
| generic wrapper over concrete struct, signature at +0x18 | 0.8034 / 0.5322 | 0.8047 / 0.5569 |
| generic wrapper over generic struct `P<A, B>`, signature at +0x18 | 0.6550 / 0.9298 | 0.6693 / 0.9280 |

The CGU/LTO sweep of the registered source (lto off/thin/fat, 1/2/16 units) never moves toward the new shape;
its best new-shape ratio is 0.7092 (thin, cg2 or cg16), where it equals the registered layout again.

## Inference

The new pair is a second encoder of the same 96-byte certificate row, inside a two-field certificate encoder
whose fields are either a tree or a deque. Concrete-struct row encoders give the new loop shape. Tuple and generic
row encoders give the registered shape. With the signature at +0x18, as the target needs, the concrete struct
also adds a stack copy of the r limbs (119/130 instructions against 115/126). So the row type is probably a
concrete struct rather than a tuple, but the exact formulation is not found. This is an inference from compiler
behaviour, not an identification.

## Unknowns and next step

- Element type and encode formulation giving the new loop without the extra copy at +0x18.
- Identity of the two-field encoders 0x5ab7ae0 / 0x5ab7ba0 and their callers 0x58200f0 / 0x5820410.
- Next: try a concrete struct whose Signature view is built in a separate always-inline function, or whose
  derive-style encode goes through `Encode::encode` on `&self` fields with a different Words field order.

## Addendum: calendar-time deque rows 0x5826990 and 0x5828000 (negative result)

Two more unregistered FDEs in the same cluster, 0x5826990..0x5826b11 (385 B) and 0x5828000..0x5828154 (340 B),
encode a deque of 32-byte rows: a 20-byte address, then a 12-byte calendar value at +0x14 passed by reference to
the registered packed-time encoders 0x4eca830 (VecWriter) and 0x4eca960 (SizeWriter). They are reached from
0x4e09fe0 and 0x4e09dd0. [civil.rs](civil.rs) builds this row as the harness `Civil` tuple, a concrete struct, a
newtype and a chrono-style `{i32, u32, u32}` value. Every form gives the same loads, call arguments and stride, but
a different register assignment of the two deque slice cursors. The ratios are 0.4039 (count, 102 against 101
instructions) and 0.4711 or 0.4622 (buffer, 113 against 112) in offline.log. The row type therefore does not
explain this gap. Scratch builds with layout seeds 18 and 20 gave the same ratios, and LTO off/thin/fat gave 0.3663 to 0.4711,
none closer. Those scratch runs are not in offline.log, so they are recorded here as unverified.

No window is registered, no byte credit is claimed and no gate changes.
