# RE-002 · Tokio scheduler and blocking pool

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. No captured program or probe was run.

## Result

The [image](linked-code.bin) contains 119 additional complete FDEs.
36,667 of 40,846 bytes agreed before placement. All 40,846 bytes agree
after placement with no masks. The 79 upgrades retain their compiler
digests and cover 33,337 bytes. Forty new intervals add 7,509 bytes.
[The offline log](offline.log) lists the comparison by exclusive
virtual-address interval. The [replay report](linked-comparison.json)
retains each source section and field, earlier witnesses and negative
controls.

| Method | Start | Bytes |
| --- | --- | ---: |
| enter_runtime | 0x5ce2cc0 | 774 |
| park_condvar | 0x5ce30d0 | 854 |
| NotifyGuard notify_waiters | 0x5ce57c0 | 1,086 |
| BlockingPool shutdown | 0x5cf3fe0 | 1,366 |
| Blocking pool Inner run | 0x5cf47f0 | 2,306 |
| Spawner spawn_task | 0x5cf5100 | 1,239 |
| Thread lifecycle spawn_unchecked | 0x5cf6e80 | 1,744 |
| CurrentThread shutdown | 0x5cfaf00 | 1,123 |
| Current-thread Context park | 0x5cfb920 | 1,211 |

Fourteen [aligned runs](linked-text.bin) cover 79 of these FDEs and
493 bytes of linker padding. The longest runs span 0x5ce3d00..0x5ce4d10
and 0x5cfab90..0x5cfc2a0. Neither the aligned images nor the independently
verified data increases the function-byte total.

## Address selection

The [driver probe](../RE-002-node115-tokio-scheduler-link/probe/) already
emits the needed Rust 1.95.0 ThinLTO sections. The comparison uses the
Tokio 1.53.1 lock and the existing signal and timer prerequisites.
Identical bodies in several units are separated by their order in
the surrounding scheduler, blocking, notification and task code.
The report records the placement intervals and all matching candidates.
Initial screening skips compiler relocation fields and relaxation
sites. Final comparisons cover every byte.

* Earlier worker FDEs at 0x5ce9aa0 and 0x5cea010 provide independent
  references to two Arc aliases. Three slots refer to the same helper.
  The one remaining alias gets the unassigned slot. In particular,
  the Builder destructor at 0x5cf1af0 supplies none of its own operands.
  A third worker FDE at 0x5ceb6d0 provides the grow_one reference.
  All three raw input hashes and complete earlier caller hashes are
  checked. The earlier timer, enter-guard and rand outputs fix the
  assertion slot, random counter and merged zero. Each witness is
  outside this packet's measured set.
* Six relative jump tables contain 26 independently recomputed
  entries. Each table has a unique complete match in the interval
  bounded by the driver error table and socket assertion. The first
  two are contiguous and determine the queue, linked-list and runtime
  literals that follow them. The next three form the Notify cluster.
* In the first trial two identical wake-list coordinates selected a
  later table and failed the 1,086-byte method. The first pair in the
  scheduler and notification sequence lies between the linked-list
  Locations at 0x64c5930 and 0x64c5cc8. Both records point to lines
  checked against the crate archive. The last batch of three metric
  coordinates occurs in the current-thread unit. Callback-table
  shapes and all their RELATIVE pointers distinguish the repeated
  task and thread descriptors.
* [Independent checks](verify.py) re-run the 1,312 shifted field
  controls (1,352 changed bytes), 671 alternate placements (2,315
  changed bytes), and one bit mutation per byte. Every control fails
  full equality. All 14 linked runs are checked against the ELF.

This result covers only the recorded spans. Remaining scheduler and
task FDEs, additional symbol aliases, external helpers and full-library
identity are unresolved. The source release is a reproducing candidate.

## Offline replay

Run the [driver prerequisites](../RE-002-node115-tokio-scheduler-link/README.md#offline-replay)
including both builds and their licensing references. Retain the
variables and run once per target directory. Both independent outputs
were compared byte for byte.

```sh
p=research/work-items/RE-002-node115-tokio-scheduler-link
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate" --signal "$cache/signal-hook-registry-1.4.8.crate" --early "$cache/signal-hook-registry-1.4.2.crate" --current "$d/current.json" --socket "$cache/socket2-0.6.5.crate"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Integrating earlier Wave 20 candidates

The consolidation replay originally stopped at “registered Wave-20
windows differ from the merge plan”. Its placement list did not yet
include the scheduler at 0x5ce2260, 0x5cf3350, 0x5cf79d0 and 0x5cf88d0
or the [IndexMap hash call](../RE-002-node115-indexmap-hash-calls-link/)
at 0x2b6e540. The replay now verifies the two packet hashes and linked
images, checks the original compiler hashes and requires the same five
registered IDs, totaling 998 bytes. The remaining non-Wave 20 rows stay
outside that replay.
