# RE-012 #3911 | LZ4 reporter poll 0x4784e90: narrowed, not matched

Network transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and independent Rust only. The node was never run.

## Result (partial)

| | Bytes | Instructions | Changed lines | Same, ignoring rsp offsets | LSDA call sites |
|---|---:|---:|---:|---:|---:|
| #115 `[0x4784e90,0x47855b4)` | 1,828 | 388 | | | 20 |
| Earlier rebuild ([tcp-reports](../README.md)) | 652 | 146 | 472 | 462 changed | |
| This rebuild | 1,794 | 384 | 110 | 10 changed | 20 |

[replay.py](replay.py) produces these numbers, and [offline.log](offline.log) and
[results.json](results.json) record them. Two fresh target directories produce identical
bytes. The extent differs by 34 bytes, so the registry window stays `extent-mismatch`.
It now points at this [rebuilt.hex](rebuilt.hex). No byte identity is claimed.

## Observations

- The task state bytes (+0x148/+0x140/+0x138), the inlined LU f64 delay and the timer
  boundary have the same layout as the [traffic poll](../traffic-poll/README.md). Here the
  delay constant is 300.0.
- Three accumulators start at zero: raw at rsp+0x20, encoded at rsp+0x28 and blocks at
  rsp+0x8. The closure is stored after the raw table iterator and captures pointers to
  them in that order. Its iterator goes to 0x477d970, which returns 32-byte rows through
  sret. The lock byte is 0x64fdcc0 and the Once is 0x64fdcf8.
- A failed unlock (0x64e0f38) unwinds to a pad that frees the rows unconditionally.
- A row length of zero skips the rows writer 0x476f4a0. Otherwise the 24-byte Vec is
  copied to a fresh slot and passed by pointer. A zero raw total skips the aggregate writer
  0x476f710. Otherwise (raw, blocks, encoded/raw) is passed by pointer. Both writers return
  a 12-byte value through RDI. If the aggregate writer unwinds, its pad frees the rows only
  when the length was zero. Normal flow does the same before the delay restarts.

## Reconstruction

The workspace is the [traffic poll](../traffic-poll/README.md) workspace with the same
boundary crate plus `sample`. The model is a library crate with 48 codegen units, built
with ThinLTO and jemalloc. The rows come from an iterator chain written inline in the loop
body: the guard is a temporary of the `let` and the closure captures the three locals.
This fixed the iterator and capture stores. A `samples(&LZ4.lock(), &mut ..)` helper left
them reordered (16 changed lines). Tuple-returning `sample_compression()` helpers, as in
`src/net-utils`, were worse (70 to 80 changed lines).

## Remaining differences (unknowns)

1. The target copies the rows Vec into a fresh slot before 0x476f4a0. The rebuild passes
   the collect slot directly. The target's frame is also 0x10 smaller (0x118 against
   0x128). In the traffic poll, binding the rows from an inlined helper's return produced
   this copy. None of the LZ4 helper shapes tried here did.
2. One load of `blocks` is scheduled before the float conversion instead of after it.

The raw changes add stack-slot coloring that follows from item 1.

## Reproduce

```bash
p=research/work-items/RE-012-node115-tcp-reports/lz4-poll
for d in work/lpa work/lpb; do
  CARGO_TARGET_DIR=$d cargo +1.95.0 build --manifest-path $p/Cargo.toml --release --offline --locked
done
python3 -B $p/replay.py work/lpa work/lpb
(cd $p && sha256sum -c MANIFEST.sha256)
```
