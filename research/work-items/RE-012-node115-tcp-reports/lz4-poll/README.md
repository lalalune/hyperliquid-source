# RE-012 #3911 | LZ4 reporter poll 0x4784e90: relocation-qualified match

Network transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and independent Rust only. The node was never run.

## Result

| | Bytes | Instructions | Changed lines | LSDA call sites |
|---|---:|---:|---:|---:|
| #115 `[0x4784e90,0x47855b4)` | 1,828 | 388 | | 20 |
| Earlier rebuild ([tcp-reports](../README.md)) | 652 | 146 | 472 | |
| This rebuild | 1,828 | 388 | 0 | 20, equal |

[replay.py](replay.py) checks the following, and [offline.log](offline.log) records the output:

- Two fresh target directories give identical bytes ([rebuilt.hex](rebuilt.hex)).
- The extent matches, and the normalized instruction listing is identical.
- The LSDA call-site table matches row for row: offsets, lengths, landing pads and actions.
- 1,612 of 1,828 bytes are raw equal. Every other byte lies in one of 59 operand fields:
  49 RIP-relative displacements and 10 rel32 calls that leave the function. Each field is
  located independently in both bodies from its decoded destination. Placing the 59
  target fields gives the target body exactly ([placed.hex](placed.hex)).
- The 41 distinct target referents map one-to-one to rebuilt referents
  ([records.json](records.json)). 19 independently known targets must bind to the expected
  rebuilt symbol:
  - the timer constructor and poll slots 0x64e13a0 and 0x64e0858 (see
    [delay-poll](../delay-poll/README.md)),
  - sdallocx 0x64df4a0, the parking_lot lock and unlock slow paths, and std `Once::call`,
  - the async resume panics, `panic_in_cleanup` and `panic_fmt`,
  - the two writers 0x476f4a0 and 0x476f710 (see [tcp-reports](../README.md)), the timer
    release, the writer drop and `from_iter`,
  - the lock and Once words of the static, and the `_Unwind_Resume` PLT stub.
- Flipping any placed field byte breaks equality.

The window `node115-fp-tcp-reports-4784e90` now uses the placed body. The old window is
kept as its `prior_candidate`. This covers one function body, its operand bindings and
its LSDA call-site table. Callees, data and the full CFI program are not claimed here.

## Observations

- The task state bytes (+0x148/+0x140/+0x138), the inlined LU f64 delay and the timer
  boundary have the same layout as the [traffic poll](../traffic-poll/README.md). Here the
  delay constant is 300.0.
- Three accumulators start at zero: raw at rsp+0x20, encoded at rsp+0x28 and blocks at
  rsp+0x8. The closure is stored after the raw table iterator and captures pointers to
  them in that order. The iterator goes to 0x477d970, which returns 32-byte rows through
  sret. The lock byte is 0x64fdcc0 and the Once is 0x64fdcf8.
- A failed unlock frees the rows unconditionally. A row length of zero skips 0x476f4a0.
  Otherwise the Vec is copied to a fresh slot and passed by pointer. A zero raw total
  skips 0x476f710. Otherwise (raw, blocks, encoded/raw) is passed by pointer. Both writers
  return a 12-byte value through RDI, which the caller ignores.

## Reconstruction ([model/src/lib.rs](model/src/lib.rs))

The model is a library crate with 48 codegen units, built with ThinLTO and
tikv-jemallocator into a bin. `boundary/` holds link-time stand-ins whose bodies are
placeholders. The decisive source shapes:

- The iterator chain is written inline in the loop body. The guard is a temporary of the
  `let`, and the closure captures the three locals. A helper taking `&mut` totals
  reorders the stores. The tuple-returning `sample_compression()` in `src/net-utils` is
  further away (70 to 80 changed lines).
- The rows writer owns and mutates its payload. With a read-only stand-in, LLVM forwards
  the caller's slot and drops the Vec copy, which also enlarges the frame by 0x10.
- `let ratio = encoded as f64 / raw as f64;` comes before the tuple
  `(raw, blocks, ratio)`. This fixes the scheduling of the `blocks` load.

## Reproduce

```bash
p=research/work-items/RE-012-node115-tcp-reports/lz4-poll
for d in work/lpa work/lpb; do
  CARGO_TARGET_DIR=$d cargo +1.95.0 build --manifest-path $p/Cargo.toml --release --offline --locked
done
python3 -B $p/replay.py work/lpa work/lpb
(cd $p && sha256sum -c MANIFEST.sha256)
```
