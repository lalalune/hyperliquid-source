# RE-012 #3911 | Traffic reporter poll 0x4781880: narrowed, not matched

Network transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and independent Rust only. The node was never run.

## Result (partial)

| | Bytes | Instructions | Changed lines | Same, ignoring rsp offsets | LSDA call sites |
|---|---:|---:|---:|---:|---:|
| #115 `[0x4781880,0x4781f09)` | 1,673 | 353 | | | 20 |
| Earlier rebuild ([tcp-reports](../README.md)) | 587 | 129 | 422 | 392 changed | |
| This rebuild | 1,692 | 353 | 62 | 8 changed | 19 |

The numbers come from [replay.py](replay.py) and are logged in [offline.log](offline.log)
and [results.json](results.json). Two fresh target directories produce identical
bytes. The extent still differs by 19 bytes, so the registry window stays
`extent-mismatch`. It now points at this [rebuilt.hex](rebuilt.hex). No byte
identity is claimed.

## What the target shows (observations)

- The outer task state byte is at +0x148. The LU f64 delay is inlined: its state is at +0x140,
  the inner wait at +0x138, and the seconds copies are at +0xb0/+0xb8/+0xc0. Three Locations
  are `base/src/lu.rs` 63:46, 74:57 and 75:5. The outer resume panic uses
  `net_utils/src/tcp/traffic_recorder.rs:64:47`.
- The timer is built through GOT 0x64e13a0 and polled through 0x64e0858. Its scheduler handle
  at +0xc8 is dropped inline. The rest is released by the direct call 0x4780ef0(+0xd8). This
  is the same boundary as [delay-poll](../delay-poll/README.md).
- The map is a `LazyLock` with its Once at 0x64fdc58 (`call_once_force`, std once.rs:219:20)
  and a parking_lot lock byte at 0x64fdc20. The map is at +8. The raw table iterator is
  built inline and passed by pointer to 0x477d440, which returns the rows through sret.
- A failed unlock (0x64e0f38) unwinds through a pad that frees the rows Vec. So the guard
  is released while the rows are already live.
- The sort has the inlined `slice::sort_by_key` shape. Lengths 2..=20 call
  `insertion_sort_shift_left` 0x4768f00 directly (offset 1, nounwind, no LSDA row). Longer
  slices call `driftsort_main` 0x476c990 through GOT 0x64eb178. That function is 276 bytes
  and has a 4 KiB stack scratch. The direct-versus-GOT split matches a generic exported
  from a library crate.
- The rows are copied to a fresh slot and passed by pointer to 0x476f920. It also gets the
  writer (task offset 0) and returns a 12-byte value through RDI, which the caller ignores.
  Vec frees in the unwind path call sdallocx with flags 0 (jemalloc, inlined dealloc).

## Reconstruction choices (inferences)

[model/src/lib.rs](model/src/lib.rs) is a library crate with 48 codegen units, linked
with ThinLTO and tikv-jemallocator into [src/main.rs](src/main.rs). This combination gives
the GOT driftsort, the direct insertion sort and sdallocx. A single-crate
`--emit=obj` probe gave a GOT driftsort but `__rust_dealloc` with alignment 8. A
bin-crate model made driftsort a direct call. Real Tokio `sleep` gave a different
drop split, so the timer uses the delay-poll extern boundary. The source shapes that moved
the comparison:

- `let mut rows = rates(&TRAFFIC.lock());`: the guard is a temporary of the let.
  This alone gives both the unlock pad that frees the rows and the sret slot that stays in
  memory. Explicit `drop(guard)`, a deferred `let rows;` and a guard-temporary
  `collect()` each put the Vec into registers (77 to 84 changed lines). A plain
  `let map = lock()` tail misses the unlock pad.
- `let rows = report(); consume(&mut writer, TrafficRows(rows));` sets the 0x118 frame.
  Passing `report()` inline gives 0x128 or the wrong slot coloring.
- The consumer returns `[u32; 3]`. This reproduces the RDI return slot.

`boundary/` holds link-time stand-ins (rate, emit, now, writer close, timer). Their bodies
are placeholders. Only the poll body is compared.

## Remaining differences (unknowns)

After stack offsets are normalized, eight lines differ:

1. Two iterator stores (`items`, `bitmask`) are scheduled in a different order.
2. The target has one extra landing pad (`jmp`) for the `driftsort_main` call. The rebuild
   shares the unlock pad.
3. The rebuild has one extra terminate block (`panic_in_cleanup`). The target shares the
   final terminate for the cleanup unlock.

The raw (non-normalized) changes add stack-slot coloring. The target keeps the consumer's
return slot, the LazyLock init closure and the duration-error format arguments in one
16-byte slot at rsp+0x20. The rebuild folds them into the 0x70-byte timer slot, which
uses disp32 encodings. This accounts for most of the 19 bytes.

## Reproduce

From the repository root, with Rust 1.95.0 and the cached packages:

```bash
p=research/work-items/RE-012-node115-tcp-reports/traffic-poll
for d in work/tpa work/tpb; do
  CARGO_TARGET_DIR=$d cargo +1.95.0 build --manifest-path $p/Cargo.toml --release --offline --locked
done
python3 -B $p/replay.py work/tpa work/tpb
(cd $p && sha256sum -c MANIFEST.sha256)
```
