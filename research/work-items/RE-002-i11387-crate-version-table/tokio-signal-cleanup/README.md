# RE-002 #11387 · Signal cleanup through Tokio watch and Arc

Foundation and transport, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d37a5e04b2511ae9eb3ca2d319c422eef0fb53b8. Non-UI static evidence.

## Evidence

The [allocator comparison](../tokio-signal-jemalloc/README.md) placed
two watch-related slots and left the error destructor unverified. This
replay checks their complete FDE bodies. The names come from the
relocations of the calling objects. It also traces 24 edges in the
actual linked probe, including both element cleanup sites, using nm,
rel32 and the probe's own relative relocations. [Offline output](offline.log)
contains the probe bytes, source objects, target bytes, FDEs, control,
slot resolutions, corruptions and placement hashes.

| ELF VA, exclusive end | Object equal | Fields | Placed equal |
|---|---:|---:|---:|
| 0x5cdd280..0x5cdd351 | 194/209 | 5 | 209/209 |
| 0x5ce8860..0x5ce887e | 27/30 | 1 | 30/30 |
| 0x5cfcc50..0x5cfcebf | 575/623 | 16 | 623/623 |

At 0x5cfcf75 the initializer calls the same error drop named by the
Debug vtable's first entry. The system control has 141 bytes. With
jemalloc the 209-byte candidate has four sized deallocation references.
The 16 exception bytes at 0x40278c agree, including the protected
indirect destructor call at +62 and the landing pad at +138. The
dynamic destructor destination remains value-dependent.

SignalInfo cleanup at 0x5cfc8f0 reaches BigNotify through 0x64ecba8
and Arc slow drop through 0x64ecc58 on normal and unwind paths.
Arc checks the sentinel, atomically decrements the weak count at +8,
and on final release passes size 336 and flags zero to _rjem_sdallocx.
Tokio 1.53.1 src/sync/watch.rs uses eight Notify entries. The compiled
loop has eight references each to NotifyGuard and parking_lot 0.12.3
RawMutex slow locking. Swapping the first guard slot for the lock slot
fails. All code comparisons use S+A-P with no masks, plus endpoint
and relocation bit flips. Placement depends on the specified destinations.

## Reproduce

Use the prior packet's archive, FDE index and tool versions from the log.
Run from the checkout root. The probe is linked only. Neither the probe
nor a captured program runs.

```sh
d=research/work-items/RE-002-i11387-crate-version-table/tokio-signal-cleanup
for n in 1 2; do
  python3 -uB "$d/replay.py" work/shr11387.crate >work/cleanup-$n.log || exit 1
  grep -E '^(placed equal|exception|object |target |LSDA |init LSDA)' work/cleanup-$n.log >work/cleanup-$n.summary
  test "$(grep -c '^linked edge' work/cleanup-$n.log)" = 24 || exit 1
done
cmp work/cleanup-1.summary work/cleanup-2.summary
grep -E '^(placed equal|exception|object |target |LSDA |init LSDA)' "$d/offline.log" | cmp - work/cleanup-1.summary
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Two initial runs stopped at the prior packet's lock assertion after a
main sync. The node115-restart-delay path manifest depends on
node115-restart-threshold while the unchanged hl-node lock lacks that edge.
The replay runs offline metadata on a temporary copy first and permits
only this exact correction or no change. The signal experiment then
requires its original single package and edge delta. No shared lock edits.
The two clean replays agreed on the summaries. Linked VAs and symbol
suffixes may vary. Existing licenses remain unchanged.

## Limits and follow-up

Retain these as alternate build evidence for node115-w20-unattributed-b-5cdd280,
node115-tokio-driver-5ce8860 and node115-w3-thinlto-vendored-crates-5cfcc50.
No new coverage or gate. No unique Tokio version or integrated link claim.
NotifyGuard at 0x5ce57c0 differs at 1064 versus 1086 bytes. Next compare
its unlock and unwind paths and the 1693-byte lock target at 0x5bb59d0.
