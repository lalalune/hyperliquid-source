# RE-002 · Tokio Builder, task callbacks and thread-local storage

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF comparison only. Neither the captured program nor the probes ran.

## Result

The [image](linked-code.bin) contains 25 additional complete FDEs.
11,759 of 12,968 bytes agreed before placement. All 12,968 bytes agree
after placement, with no masks. Ten upgrades retain the earlier compiler
digests and cover 8,589 bytes. Fifteen new intervals add 4,379 bytes.
The [offline log](offline.log) gives exclusive virtual-address intervals
and the [report](linked-comparison.json) retains linkage fields and
negative controls.

| Method | Start | Bytes |
| --- | --- | ---: |
| AtomicWaker register_by_ref | 0x5ce91b0 | 769 |
| I/O Driver turn | 0x5ceed20 | 729 |
| BlockingRegionGuard block_on_timeout | 0x5cf27c0 | 747 |
| spawn_blocking | 0x5cf4540 | 685 |
| Wheel poll | 0x5cf6510 | 870 |
| Wheel insert | 0x5cf6880 | 319 |
| Builder build | 0x5cf9600 | 4,785 |

## Linkage and limits

* The earlier std thread initializer and Tokio context identify the
  thread handle, context and parker positions. The panic counter uses
  the earlier sysroot accessor. GNU as and rust-lld recreate the
  captured PT_TLS sizes, alignment, two relaxation forms and all 18
  thread-local fields. The control displaces each object by eight bytes.
* Builder's blocking pool helper differs across optimization contexts.
  The driver variant failed the shape comparison. The earlier runtime
  probe's 721-byte section instead has a single compatible Tokio FDE
  and the same unlinked compiler hash as that registered helper.
  This places the helper without crediting its unresolved fields.
* Timer and worker reports constrain the task counters and thread
  initializer. The mio 1.2.5 archive from the lock verifies the events
  Location. The error formatter uses the earlier I/O vtable's function
  and unique GOT slot. The task vtable checks all seven function fields.
* Five 344-byte formatter FDEs have the same compiler template.
  Distinct symbols in the probe resolve to the same implementation.
  Compare that template at every compatible Tokio placement. The
  five vtables before the sixth formatter use those five callback
  addresses in a different order. Six consecutive byte-aligned
  assertion FDEs test the order of the six vtables preceding the
  Arc overflow descriptor. The first five use a common assertion
  template and the last uses the distinct 422-byte callback. Names
  of the stripped generic instantiations remain unresolved.
  The [aligned spans](linked-text.bin) reproduce both groups including
  40 bytes of padding. These bytes overlap the main measurement.
* The timer wheel's two callers each test all six assertion slots.
  Each selects the same unique slot, 0x64ecbd8, for the shared
  compiler symbol. The other caller's result supplies each final
  binding. No final field comes from its own measured displacement.

The [independent check](verify.py) replays 360 shifted fields
(371 changed bytes), 282 alternate bindings (794 changed bytes) and
12,968 one-bit mutations. All fail equality. Helpers and data records
do not count as additional code. This result leaves other Tokio
functions, full dependency versions and ELF equivalence unresolved.

## Offline replay

Use the [scheduler prerequisites](../RE-002-node115-tokio-scheduler-link/README.md#offline-replay)
including the same builds and licensing references. Keep the variables
and run once per target directory. Both runs produced identical files.

```sh
p=research/work-items/RE-002-node115-tokio-builder-link
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate" --signal "$cache/signal-hook-registry-1.4.8.crate" --early "$cache/signal-hook-registry-1.4.2.crate" --current "$d/current.json" --socket "$cache/socket2-0.6.5.crate" --mio "$cache/mio-1.2.5.crate"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
