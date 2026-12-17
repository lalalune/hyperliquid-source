# RE-002 · Rayon thread pool and Crossbeam work stealing

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

All 100 FDEs from 0x5bbbb60 to 0x5bc3d60 exclusive match the linked
source. The [aligned image](linked-text.bin) covers 33,280 bytes and
includes 725 bytes of GNU as and Rust LLD alignment. The
[newly exact methods](linked-code.bin) cover 93 FDEs and 31,422 bytes.
The input sections already agree at 29,005 positions. All relocation
fields and relaxed instructions participate in final equality. The
[comparison report](linked-comparison.json) keeps seven prior exact
methods separate. This work adds 42 new methods and 7,810 bytes to
the measured denominator and upgrades 51 existing records.

| Registry dependency | Upgrades and additions | Prior exact |
| --- | ---: | ---: |
| vendored-crates | 31 | 0 |
| rust-core | 43 | 5 |
| rust-std | 11 | 0 |
| rust-alloc | 8 | 2 |

## Source and placement

The [retention harness](probe/src/main.rs) keeps a custom pool, the
global pool and a parallel iterator alive through ThinLTO. Its eight
rayon_core units carry the scheduler, registry, worker sleep, queue,
error and lifecycle paths, including imported generic methods. The
[lock](probe/Cargo.lock) selects rayon 1.10.0, rayon-core 1.12.1,
crossbeam-deque 0.8.5, crossbeam-epoch 0.9.20 and crossbeam-utils 0.8.23.
Each crate retains the MIT and Apache-2.0 notices from its checked
archive. Rust retains its own terms. The [control build](earlier/Cargo.lock)
with crossbeam-epoch 0.9.18 supplies lines 494, 385 and 446. Node #115
instead has 507, 398 and 459 at the respective columns in internal.rs,
as emitted with 0.9.20. Compatibility does not uniquely identify the
original graph, versions, generic parameters or linker invocation.

* [The verifier](rebuild.py) requires the complete FDE order, checks
  each old source hash or prior exact body, and verifies 32 source
  locations and eight tables starting after the preceding
  [Rand region](../RE-002-node115-rand-link/README.md). It checks all
  table words and RELATIVE pointers, including the two closure entries
  and the separate PoisonError vtables. Literal sequences straddle a
  [504-byte case table](jump-table.bin). The 126 source relocations
  in that table are independently linked and checked.
* A 79-byte panic_unwind cleanup method has one GOT-addressable FDE
  shape. The separate 9-byte resume_unwind thunk has five. The libstd
  text section order places it between rust_oom and get_backtrace_style.
  Changing it to any of the other four fails. The existing registry
  supplies the five named std helper addresses. These helpers remain
  outside the credited interval.
* The neighboring Rand and Rayon globals constrain THE_REGISTRY_SET
  and THE_REGISTRY. The XorShift counter follows the registry. The
  thread ID counter is positioned before the standard error object
  and [EXITING_THREAD_ID](../RE-002-node115-openssl-probe-link/README.md),
  with a word for the preceding byte-sized globals. The stack minimum
  is the sole BSS slot in the four entries before run_spawn_hooks.
* The disjoint is_zero_slow_path method confirms LOCAL_PANIC_COUNT at
  PT_TLS offset 3360. The Rayon worker offset 3320 follows Rand's
  slot and the lock latch, before output capture and spawn hooks.
  Rust LLD relaxes three source GOTTPOFF forms in a PIE with matching
  segment geometry. An eight-byte shift verifies the prefix is stable.
  The relaxed displacement changes with the assigned TLS offset.
* The private Crossbeam collector occupies 16 initialized bytes with
  73 aligned candidate positions. Both work-stealing paths independently
  try all 73 by 203 legal TLS handle positions. The lazy storage
  initializer uses only the 73 collector choices. Each linked body has
  one complete match. Holding each out, the other methods still fix
  the required data address 0x64f06a0 and TLS offset 3064. The
  [raw SHA-256 array](trial-hashes.bin) follows outcomes in report
  order, then ascending collector VA and ascending TLS offset, with
  32 bytes per digest. It preserves all 29,711 trials.
* The 93 newly exact sections reject 808 individual field shifts.
  The seven prior methods reject 27 more. The report also retains
  183 alternate placements across the interval and 126 independent
  case shifts. No target instruction operand supplies a link value.
  A finite search or source resemblance alone receives zero credit.

## Offline replay

Use rustc 1.95.0, GNU as and ar, Rust LLD, Python with pyelftools 0.33
and the locked archives. The [build and replay logs](offline.log)
record two target directories with local paths shortened. Neither the
probes nor the captured node were executed.

```sh
p=research/work-items/RE-002-node115-rayon-link
base=research/work-items/RE-002-node115-tokio-runtime-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show e1cf3043beafed90ffe62bb7c58b364054d95124:research/byte-windows.json > "$d/latest.json"
bash "$base/compile.sh"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

These checks cover only the reported interval. Other instantiations,
external callees, the full dependency set and the rest of the ELF
remain separate verification questions.

## Reproducing the registry

The original Wave 20 verifier stopped at `registered Wave-20 windows
differ from the merge plan` after applying the five Rayon and 20
collection placements. It replays a fixed list of packets and compares
all 8,489 rows. It could not reproduce the new placements. Its list now
also covers these five Rayon rows (1,232 bytes), one recursive tree user
(263 bytes), 19 queue users (4,917 bytes) and eight queue aliases (2,031
bytes). The prior record and digest checks still apply. The census and
skip order are unchanged. Running the following command reproduced
8,489 merged windows and 839 skipped duplicates.

```sh
python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify
```
