# RE-002 #11387 · Tokio NotifyGuard cleanup destinations

Foundation, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a480628214170aae9ace2c664d410cc7eb0c4264. Static non-UI analysis.

## Evidence

The signal build previously stopped at the 1064 versus 1086 byte
NotifyGuard difference. Four linked probe calls now identify three
children. Five #115 calls reach those children. In particular the probe
calls the local NotifyWaitersList drop directly once, while #115 uses
slot 0x64ecbf8 twice. The scheduler comparison remains the matched parent.
[Offline log](offline.log) records full object and target bytes, actual
linked parent and edges, ELF VA FDEs, displacements and exception data.

| Exclusive ELF VA range | Inferred Tokio 1.53.1 cleanup | Raw | Placed | Exception bytes |
|---|---|---:|---:|---:|
| 0x5cef960..0x5cef9d6 | wake_all DropGuard | 112/118 | 118 | 24 |
| 0x5ceff70..0x5ceffe6 | WakeList | 112/118 | 118 | 24 |
| 0x5ce6860..0x5ce6936 | NotifyWaitersList | 190/214 | 214 | 28 |

Equal sizes and identical exception bytes would confuse the first two.
The first computes a count from the argument pointer difference shifted
right four. The second loads the count from +512. Both still dispatch
through dynamic waker callbacks. The third reaches parking_lot slow lock
and unwind unlock. Two linked_list.rs panic locations agree at 385:61
and 403:73. The file lengths differ, 98 versus 67. No path replacement.
All three comparisons use S+A-P on 12 compiler fields without masks.
Endpoint and field flips fail as do changed exception bytes.

## Reproduce

Use the archive and FDE index from [signal pair](../tokio-signal-pair/README.md).
The replay reuses its offline release build and the temporary lock check
from signal cleanup. No metadata correction was required here. The sole
experimental delta adds signal-hook-registry 1.4.2 for Tokio signal.
Rust 1.95.0, ThinLTO, 16 codegen units, overflow checks, system allocator.
No linked probe or capture runs. From the repository root run

```sh
d=research/work-items/RE-002-i11387-crate-version-table/tokio-notify-drops
for n in 1 2; do
  python3 -uB "$d/replay.py" work/shr11387.crate >work/dlog$n || exit 1
  grep -E '^(object |target |exception |placed equal|location )' work/dlog$n >work/dsum$n
  grep -E '^(object |target |exception |placed equal|location )' "$d/offline.log" | cmp - work/dsum$n || exit 1
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Both clean builds agreed on those records. Symbol suffixes can vary.
Shared checks on the base failed on the perp_trade_limits.rs digest
and missing comparison evidence pin. Licenses unchanged. Retain as
additional attribution for node115-vendor-5cef960, 5ceff70 and 5ce6860.
No coverage, release uniqueness or gate claim. Next isolate feature
effects on the parent and distinguish the two mutex paths.
