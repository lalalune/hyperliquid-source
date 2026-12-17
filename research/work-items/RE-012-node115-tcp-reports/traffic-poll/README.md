# RE-012 #3911 | Traffic reporter poll 0x4781880: relocation-qualified match

Network transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and independent Rust only. The node was never run.

## Result

| | Bytes | Instructions | Changed lines | LSDA call sites |
|---|---:|---:|---:|---:|
| #115 `[0x4781880,0x4781f09)` | 1,673 | 353 | | 20 |
| Earlier rebuild ([tcp-reports](../README.md)) | 587 | 129 | 422 | |
| This rebuild | 1,673 | 353 | 0 | 20, equal |

[replay.py](replay.py) checks the following, and [offline.log](offline.log) records the output:

- Two fresh target directories give identical bytes ([rebuilt.hex](rebuilt.hex)).
- The extent matches, and the normalized instruction listing is identical.
- The LSDA call-site table matches row for row: offsets, lengths, landing pads and actions.
- 1,460 of 1,673 bytes are raw equal. Every other byte lies in one of 57 operand fields:
  47 RIP-relative displacements and 10 rel32 calls or jumps that leave the function. Each
  field is located independently in both bodies from its decoded destination. Placing the
  57 target fields gives the target body exactly ([placed.hex](placed.hex)).
- The 40 distinct target referents map one-to-one to rebuilt referents
  ([records.json](records.json)). 20 independently known targets must bind to the expected
  rebuilt symbol:
  - the timer constructor and poll slots 0x64e13a0 and 0x64e0858 (see
    [delay-poll](../delay-poll/README.md)),
  - sdallocx 0x64df4a0, the parking_lot lock and unlock slow paths, and std `Once::call`,
  - the async resume panics, `panic_in_cleanup`, `panic_fmt` and the
    `TryFromFloatSecsError` Display slot,
  - the writer 0x476f920 (see [tcp-reports](../README.md)), the timer release 0x4780ef0,
    the writer drop 0x4780d00 and `from_iter` 0x477d440,
  - `insertion_sort_shift_left` 0x4768f00 (direct) and `driftsort_main` (GOT 0x64eb178),
  - the lock and Once words of the static, and the `_Unwind_Resume` PLT stub.
- Flipping any placed field byte breaks equality.

The window `node115-fp-tcp-reports-4781880` now uses the placed body. The original
587-byte window is kept as its `prior_candidate`. This covers one function body, its
operand bindings and its LSDA call-site table. Callees, data and the full CFI program are
not claimed here.

## Observations

- The outer task state byte is at +0x148. The LU f64 delay is inlined: its state is at +0x140,
  the inner wait at +0x138, and the seconds copies are at +0xb0/+0xb8/+0xc0. Three Locations
  are `base/src/lu.rs` 63:46, 74:57 and 75:5. The outer resume panic uses
  `net_utils/src/tcp/traffic_recorder.rs:64:47`. The delay constant is 30.0.
- The timer is built through GOT 0x64e13a0 and polled through 0x64e0858. Its scheduler handle
  at +0xc8 is dropped inline. The rest is released by the direct call 0x4780ef0(+0xd8).
- The map is a `LazyLock` with its Once at 0x64fdc58 and a parking_lot lock byte at
  0x64fdc20. The map is at +8. The raw table iterator is built inline and passed by pointer
  to 0x477d440, which returns the rows through sret.
- A failed unlock (0x64e0f38) unwinds through a pad that frees the rows Vec.
- The sort has the inlined `slice::sort_by_key` shape. Lengths 2..=20 call
  `insertion_sort_shift_left` 0x4768f00 directly. Longer slices call `driftsort_main`
  through GOT 0x64eb178.
- The rows are copied to a fresh slot and passed by pointer to 0x476f920 together with the
  writer (task offset 0). 0x476f920 returns a 12-byte value through RDI, which the caller
  ignores. Its return slot, the LazyLock init closure and the duration error format
  arguments share one 16-byte slot at rsp+0x20.

## Reconstruction ([model/src/lib.rs](model/src/lib.rs))

The model is a library crate with 48 codegen units, built with ThinLTO and
tikv-jemallocator into a bin ([src/main.rs](src/main.rs)). This gives the GOT driftsort,
the direct insertion sort and sdallocx. `boundary/` holds link-time stand-ins (rate,
emit, now, writer close, timer) whose bodies are placeholders. The source shapes that
decided the match (inferences; the alternatives are not logged as numbers):

- The iterator chain is written inline in the loop body:
  `let mut rows: Vec<_> = TRAFFIC.lock().iter().map(..).collect();`. The guard is a
  temporary of the `let`. Building the rows in a separate `rates(&map)` helper and
  `report()` function (the earlier 1,692-byte candidate of this packet) changes the
  order of the iterator stores, the landing pad of the `driftsort_main` call, the
  terminate blocks and the stack slot coloring.
- `rows.sort_by_key(order)` and the writer call follow in the same loop body, and the
  writer takes the `Vec` by value with no wrapper struct.
- The writer stand-in owns and mutates its `Vec` (`black_box(&mut rows)` on the parameter).
  With a read-only stand-in, LLVM forwards the caller slot and drops the copy before the
  call. Wrapping the parameter in a local struct inside the stand-in also counts as read-only.
- The map is `std::collections::HashMap`. The `hashbrown` 0.16.1 crate with
  `RandomState` adds an empty-table check and moves further away.

## Reproduce

```bash
p=research/work-items/RE-012-node115-tcp-reports/traffic-poll
for d in work/tpa work/tpb; do
  CARGO_TARGET_DIR=$d cargo +1.95.0 build --manifest-path $p/Cargo.toml --release --offline --locked
done
python3 -B $p/replay.py work/tpa work/tpb
(cd $p && sha256sum -c MANIFEST.sha256)
```
