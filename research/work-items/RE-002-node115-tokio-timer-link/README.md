# RE-002 · Tokio timers, queues and I/O

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [source-built bodies](linked-code.bin) reproduce 28 complete FDEs and
8,291 bytes. Sixteen existing windows receive raw linked matches. Twelve
new windows add 3,325 bytes of measured scope. [All twelve separate
runs](linked-text.bin) also include 232 alignment bytes, 541 bytes in
three previously exact FDEs and the prior 136-byte wake_by_ref_arc_raw.
These 909 additional bytes receive zero new body credit.

| Selected run | FDEs | Bytes with alignment |
| --- | ---: | ---: |
| 0x5ce0850 to 0x5ce0af0 | 4 | 672 |
| 0x5ce3670 to 0x5ce3d00 | 4 | 1,680 |
| 0x5ceaa20 to 0x5ceafd0 | 3 | 1,456 |
| 0x5cee190 to 0x5ceed20 | 13 | 2,960 |
| 0x5cfdd00 to 0x5cfe0f0 | 1 | 1,008 |

The last run links the [context](../RE-002-node115-tokio-context-link/README.md)
and [runtime](../RE-002-node115-tokio-runtime-link/README.md) intervals.
Together they match every byte from 0x5cfc6f0 up to 0x5cfe520, 27 FDEs
and 202 alignment bytes, 7,728 bytes in all. The SHA-256 is
`890e505b3220483b557edcd8ac748ec844fc975809ab3ddf4dda98c64c8ceeb1`.

## Placement and remaining uncertainty

* The [new probe](main.rs) keeps timer reset, sleep, timeout and interval
  reachable alongside the earlier runtime calls. [The build](compile.sh)
  uses the pinned runtime Cargo.lock with the local package name changed
  and checks each resulting lock and manifest. It varies only Tokio's
  package-level codegen units across 4, 8 and 12, with the same dependency
  versions, overflow checks and ThinLTO. The earlier runtime probe supplies
  some additional objects. These are compatible configurations. The original
  crate graph, build flags and concrete generic instantiations remain open.
  [Tokio 1.53.1](../RE-002-node115-tokio-runtime-link/TOKIO-LICENSE)
  retains its MIT license. Rust retains its original MIT or Apache-2.0 terms.
* The [worker proof](../RE-002-node115-tokio-worker-link/README.md) placed
  OwnedTasks::new, Driver::park, Local::push_overflow and Local::push_back
  as helpers. All four complete bodies now match. Two input sections emit
  the same 223-byte OwnedTasks::new. The [verifier](rebuild.py) compares
  both independently and credits one FDE.
* Five writable objects produce a unique aligned 112-byte .data run at
  0x64fedd8 immediately before tracing GLOBAL. They are NEXT_OWNED_TASKS_ID,
  ORPHAN_QUEUE, the random counter, signal GLOBALS and NEXT_ID in that
  order. Only the last ID has a GOT slot. Substituting either of the other
  unit-valued counters for NEXT_OWNED_TASKS_ID fails. Both orphan handlers
  use the same queue base with their original signed RELA addends.
* The queue's assert_failed slot follows from the complete links of
  two consecutive core assertion helpers, using adjacent Debug vtables
  and the assert_failed_inner GOT. Only one of 15 aligned eight-byte
  representations of 256 lies between the two known .rodata.cst8
  constants from Context::run. All 14 alternatives fail. Earlier worker
  waker and Location anchors distinguish repeated WakeList panic sites.
* The Error table at 0x64c6458 precedes the four method pointers for the
  RawWaker. The std formatting adapter uses its own four-entry vtable at
  0x64c65e8 and the immediately following io/mod.rs Location. Two entries
  are checked through the linked short methods. The other two pointees
  remain open. The two candidate std::io::Error drop methods have separate
  source sections, distinct extents and prior exact registry entries.
* The [report](linked-comparison.json) retains the raw source and linked
  hashes, FDEs, PC32, PLT32 and GOTPCREL destinations and all negative
  controls. There are 293 individual field shifts for the 28 bodies,
  nine more for the second task constructor, and 20 alternative controls.
  No target instruction operands supply linkage values. All final
  comparisons include every byte without normalization.
* The timer gap at 0x5cea7c0 remains open. The 564-byte reregister input
  shares 265 relocation-free ten-byte source fragments with the sole
  599-byte FDE between task wakers and process_at_time. The next best
  candidate shares 48. This supports a placement only. The 468-byte
  neighbor at 0x5ceafd0 is also open. Four helper placements use the
  earlier ledger for io::Driver::turn and shutdown, signal::Driver::process
  and current_thread::Handle::wake. Their differing input lengths remain
  in the report. No whole-module or runtime equivalence is asserted.

## Locked offline replay

Use Rust 1.95.0, the earlier runtime Cargo cache, GNU as, rust-lld and
Python with pyelftools 0.33 from the repository root. Neither probe
nor the target was executed. The [log](offline.log) preserves the
original compiler survey, negative comparisons and independent repeat.

```sh
p=research/work-items/RE-002-node115-tokio-timer-link
base=research/work-items/RE-002-node115-tokio-runtime-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
bash "$base/compile.sh"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
