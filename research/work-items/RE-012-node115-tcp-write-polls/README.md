# RE-012 | TCP write polls 0x5ab5be0 and 0x2b7a290: relocation-qualified matches

Network transport (net_utils TCP stream writer). Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and independent Rust only. The node was never run.

## Result

| Function | #115 extent | Bytes | Earlier rebuild | This rebuild | LSDA call sites |
|---|---|---:|---:|---:|---:|
| `Stream::write_body` poll | `[0x5ab5be0,0x5ab6cdc)` | 4,348 | 3,819 ([chunk-write](../RE-012-node115-chunk-write/README.md)) | 4,348 | 43, equal |
| `Stream::write_timed` poll, body inlined | `[0x2b7a290,0x2b7b523)` | 4,755 | 3,027 ([greeting-write](../RE-012-node115-greeting-write/README.md)) | 4,755 | 47, equal |

[replay.py](replay.py) checks the following for both functions, and [offline.log](offline.log)
records the output of [reproduce.sh](reproduce.sh):

- Two fresh target directories per workspace give identical object bytes, relocation lists
  and LSDA tables ([write-body.rebuilt.hex](write-body.rebuilt.hex),
  [write-timed.rebuilt.hex](write-timed.rebuilt.hex)).
- The rebuilt STT_FUNC has the length of the complete #115 FDE.
- The LSDA call-site table (offsets, lengths, landing pads, actions) is equal row for row.
- Every byte outside the relocation fields of the post-LTO object is equal: 3,984 of 4,348
  and 4,277 of 4,755 bytes are raw equal before placement. The remaining bytes lie in 111 and
  118 four-byte PC32, PLT32, GOTPCREL and GOTTPOFF fields. The three GOTTPOFF fields belong
  to `mov reg, [rip+x@GOTTPOFF]` loads of Tokio's runtime context. A static link rewrites
  them to `mov reg, imm32` (initial-exec to local-exec relaxation). The replay applies that
  rewrite to the three opcode bytes before each field and requires the result to be equal.
- Placing the target's field values gives the target bodies exactly
  ([write-body.placed.hex](write-body.placed.hex), [write-timed.placed.hex](write-timed.placed.hex)).
  Flipping any placed or relaxed byte breaks equality.
- Each relocation symbol maps to one target referent and each target referent to one symbol:
  65 and 67 distinct referents ([records.json](records.json)). Independent checks bind:
  - GOT slots that the target names by dynamic symbol: `memcpy`;
  - PLT stubs named by their JUMP_SLOT: `_Unwind_Resume`;
  - 21 and 23 direct calls or jumps land on #115 FDE starts;
  - the other referents lie in `.rodata` and `.data.rel.ro`.

The windows `node115-fp-chunk-write-5ab5be0` and `node115-fp-greeting-write-2b7a290` now use
the placed bodies. The old extent-mismatch windows are kept as their `prior_candidate`. This
covers two function bodies, their operand bindings and their LSDA call-site tables. Callees,
data contents and the full CFI programs are not claimed here.

## Reconstruction

[wire/src/lib.rs](wire/src/lib.rs) models the stream writer and
[lu/src/lib.rs](lu/src/lib.rs) the shared timeout wrapper. The two workspaces
[body/](body/Cargo.toml) and [timed/](timed/Cargo.toml) differ only in the driver crate
`user`: which futures it instantiates, its codegen-unit count and the "company" functions
described below. [sys/](sys/Cargo.toml) builds the vendored `tikv-jemalloc-sys` 0.6.1 sources
with the configuration of a Linux build (`cfg(prefixed)`) and without the C library, because
only the post-LTO objects are compared. [link.sh](link.sh) is the stand-in linker that keeps
those objects.

Source shapes the bytes depend on:

- `write_body(&mut self, payload, wait: Option<f64>, compress: bool)` builds a
  `(Cow<[u8]>, u8)` pair: `Cow::Owned(lz4_flex::block::compress_prepend_size(payload))` with 1,
  or the borrowed payload with 0. The compression time is recorded through an inlined
  `compressed(raw, encoded, seconds)` method, with `lu::elapsed(started)` as an argument.
- The frame is `u32::try_from(len)?`, a `Vec::with_capacity(len + 5)`, the big-endian length,
  the flag byte and the body, sent in `chunks(4_000_000).enumerate()`. Each chunk is an
  `async` block awaited through `lu::transfer(operation, wait.unwrap_or(20.0), "tcp_chunk").await??`.
- `lu::transfer` and `lu::connect` forward to one `measure` future that wraps
  `tokio::time::timeout` and returns its output unchanged. A wrapper that inspects or records
  the result produces a different state layout.
- `write_timed` computes the compression predicate with non-short-circuit `&` over
  `len > 1024` and the two port tests, then awaits `write_body`. With a second caller
  (`write_raw`) the body stays a separate poll (0x5ab5be0). With `write_timed` as its only
  user, LLVM inlines it (0x2b7a290).

## Build recipe for large async polls

The source alone does not fix these bodies. With the source above, the following decide
the result, and the same recipe is the starting point for the other polls of this family.

1. Thin LTO, `overflow-checks = true`, opt-level 3, Rust 1.95.0, lz4_flex 0.14.0 with
   default features, Tokio 1.53.1 and anyhow 1.0.86.
2. The global allocator must reach jemalloc through `_rjem_*` symbols, as the tikv
   jemalloc crates do on x86-64 Linux. Build `tikv-jemalloc-sys` from its sources with
   `cfg(prefixed)`, as [sys/build.rs](sys/build.rs) does; no C library is needed for
   object comparison. Without that cfg the crate declares plain `malloc` and friends.
   LLVM knows `malloc` as an allocation function, and frames and cleanups change.
3. The poll is instantiated in the crate that instantiates the future (`user` here), so the
   codegen units of that crate matter, not those of `wire`. Generic standard library helpers
   used by the poll (`alloc::raw_vec`, `Vec` growth and extend, anyhow construction) are
   placed in their own units. Which of them share the poll's unit changes register
   allocation and cleanup folding.
4. "Company" functions in `user` model the other users of those helpers in the node's much
   larger crate: Vec fills, extend, resize and split_off on several element types, and
   other anyhow templates. Varying their number and the codegen-unit count (1 to 5) and
   comparing about 30 to 40 builds of 15 seconds each found these bodies once the source was
   right. A useful signal that the source is right: at least about 97 percent of the
   mnemonics agree and the remaining differences are register choices or duplicated cleanup
   tails.

Negative results kept from the search:

- Fat LTO, opt-level 2 or several codegen units for lz4_flex, a non-inline compression
  helper, an enum or two separate variables for the body, and a separate `let seconds` for
  the recorded time all move further away.
- In the search, no build without company functions gave either body.
- Observed while applying the recipe to the frame reader poll 0x5ab4390 (not claimed
  here): a poll whose address is taken keeps the return pointer in RAX, while the #115
  reader poll, which has only direct callers, does not. Drivers for such polls should await
  the future from ordinary async callers instead of taking the poll's address.

## Cleanup tails: drop flags and landing pads

Near misses often differ only in cleanup code. #115 keeps one shared tail selected by a flag
register, where a rebuild duplicates the tail for each path. The
[cleanup-tail probe](cleanup-tail/probe.py) shows one cause on the rayon-core `join_context`
closure 0x2951bf0 of the per-asset mark collection
([RE-007](../RE-007-node115-risk-mark-collect/README.md)). It builds a Vec-source model
([cleanup-tail/src/main.rs](cleanup-tail/src/main.rs)) four times and compares the closure
with the target ([probe.log](cleanup-tail/probe.log)). The model pins the crate versions that
#115's panic locations select: rayon 1.10.0 (`plumbing/mod.rs:427:25`, `len - mid`),
rayon-core 1.12.1 (`sleep/counters.rs:258:9` and `job.rs:102:32`) and crossbeam-deque 0.8.5
(`deque.rs:64:33` and `407:29`, as in
[RE-002-node115-rayon-bridge-jobs](../RE-002-node115-rayon-bridge-jobs/README.md)). The
earlier probe used rayon 1.12.0, rayon-core 1.13.0 and crossbeam-deque 0.8.8. The first two
rows give the same closure bytes and differences under both version sets:

| Build | Closure bytes | `LinkedList::drop` in the cleanup | Unmasked byte differences |
|---|---:|---|---:|
| driver crate, 3 codegen units | 1,618 | plain `call` (3 sites, no landing pad) | 1,246 |
| 4 codegen units and five `LinkedList` users (`--features company`) | 1,618 | `invoke` (1 site, landing pad) | 125, of which 11 remain around a 4-byte insertion |
| 5 codegen units and the same users | 1,586 | `invoke` (1 site, landing pad) | 1,301 |
| 5 codegen units, the same users and six `rayon::vec` users (`--features company,vecpad`) | 1,586 | `invoke` (1 site, landing pad) | 1,301 |

In the first build `LinkedList::drop` is in the closure's codegen unit. LLVM infers that it
cannot unwind, so the cleanup calls it with a plain `call`. The block that calls it and then
tests the drop flag is then small enough for LLVM jump threading, which copies it into each
landing pad. The register allocation and stack slots of the whole function also change; most
of the 1,246 bytes are stack offsets. In the second build the five `LinkedList` users keep
`alloc::collections::linked_list` in its own unit. The closure must then use `invoke`, which
leaves nothing to thread. The flag tail matches #115 (`mov bpl,1` ... `test bpl,bpl`).

Rule for the fleet: when #115 has a flag-selected shared cleanup tail and the rebuild
duplicates it, the drop function called in that tail is defined in a different codegen
unit in #115. Add users of that drop function's upstream module so that the module stays a
separate unit. rustc's initial partition puts an upstream generic in a unit named after its
defining module (here `alloc::collections::linked_list`), so the users need not be near the
target code. Partitioning decides this; the source does not.

The remaining difference: #115 reaches one shared landing pad through two separate 2-byte
`jmp` pads at +0x562 and +0x564. In the 4-unit probe, after skipping those 4 bytes, all 11
differing bytes are rel8 jump displacements across them. The earlier version of this section
called that machine block placement. That was wrong. The pads are distinct in the IR, so this
is an IR difference. In the 4-unit build, three call sites unwind to one LLVM `landingpad`
(probe.log, `site pads`): the second-half `helper` call, `unwrap_failed`, and the
`len - mid` overflow panic of `StackJob::run_inline`. In #115 the `helper` call unwinds to
+0x564, the overflow panic to +0x562, and `unwrap_failed` to +0x5b4. The probe's
`jmp-rel8 landing pads` field lists 0x52b, 0x562, 0x564 and 0x5aa for #115, and 0x52b and
0x5a6 for the 4-unit build.

Harness inspection, not logged (`-C llvm-args=-print-after-all` filtered to the closure,
`run_inline` and the `helper` closure): the three sites already share one pad when the
pre-link inliner places `run_inline` in the closure. The `helper` closure (`bridge_producer_consumer`,
plumbing/mod.rs) unwinds through a drop-flag pad that drops the captured `DrainProducer<u64>`.
When `<DrainProducer as Drop>::drop` is in the same unit, inlining empties that pad before
it reaches the closure. The probe's `DrainProducer::drop` field records where that function
is defined:

- 4 units: defined in the closure's unit. The overflow panic shares the `unwrap_failed`
  pad (0x5b0).
- 3 units and 5 units: defined in another unit. The overflow panic gets its own 2-byte
  `jmp` pad (0x55c and 0x548), as at #115 +0x562.

None of the four builds gives the `helper` call its own pad. The
[partition simulator](#codegen-unit-simulation) explains the 5-unit rows. With `company` alone,
`rayon::vec` (and so `DrainProducer::drop`) already leaves the closure's unit. `run_inline`,
`call_b`, the `helper` closure and the `join_context` closure stay together, and
`LinkedList::drop` stays in another unit. The six `vecpad` users keep that grouping
([cgusim.log](cgusim.log), `show` rows, checked against rustc), and the closure is byte for
byte the `company` result: 1,586 bytes, 1,301 differences, the same pads. So with
`LinkedList::drop` in another unit, as the #115 flag tail requires, `DrainProducer::drop` in
the closure's unit gives the #115 length and 125 differences. Moving it out gives the
1,586-byte shape. Neither placement makes the two #115 trampolines, so placing these two drop
functions does not explain them. Their cause stays open. Three harness sweeps (not logged) found no 1,618-byte closure with fewer than
125 differing bytes: 23 builds adding `par_drain`, `len` or `count` users of `rayon::vec`;
30 builds adding `LinkedList`, `filter_map` and `sum` users at 4 to 6 units; 81 builds over
0 to 8 `LinkedList` users at 4 to 16 units. The probe does not close
0x2951bf0 and no window changes.

Observed in the work harness, not reproduced by this packet:

- `-C llvm-args=-jump-threading-threshold=3` (or lower) on the 3-unit build reproduces the
  #115 flag tail, and 4 or more does not (the default is 6). That confirms jump threading;
  the flag is only a diagnostic, and #115 was built without it.
- Incremental compilation (`CARGO_INCREMENTAL=1`) also keeps the flag. It changes both write
  polls of this packet, so #115 was not built incrementally.
- The frame reader 0x5ab4390 differs by one duplicated tail (flag and state stores followed
  by `_Unwind_Resume`) that #115 shares. Turning off jump threading changes much more of
  that function, so that duplicate comes from machine tail duplication or block
  placement. It stays open.

## Codegen-unit simulation

[cgusim.py](cgusim.py) predicts rustc 1.95's codegen-unit partition of one crate. The
docstring gives the merge rule from `rustc_monomorphize` partitioning. Inputs come from one
diagnostic build at 256 units with `-Zprint-mono-items`, `-Zdump-mono-stats`,
`-Zdump-mir=drop_in_place` and `-Zself-profile` (`RUSTC_BOOTSTRAP=1`; diagnostics only, never
in a recipe). The tool then builds at N units and compares item by item. Rustc's own
`codegen_unit_size_estimate` events (self-profile) check every initial and final unit size.
[cgusim.log](cgusim.log) records four exact checks (`cgusim/*.json.gz` keep each input and
rustc's partition; the test replays them offline):

| Crate | Units | Items | Initial units, sizes equal to rustc | Items in the predicted unit |
|---|---:|---:|---:|---:|
| closed poll 0x5ab5be0 (`body`, `user`) | 2 | 989 | 30/30 | 989/989 |
| closed poll 0x2b7a290 (`timed`, `user`) | 4 | 1,525 | 24/24 | 1,525/1,525 |
| cleanup-tail `company` | 4 | 812 | 48/48 | 812/812 |
| cleanup-tail `company,vecpad` | 5 | 902 | 49/49 | 902/902 |

The final units also match rustc's sizes and its `cgu.N` names. Final merges can be decided by
a margin of 3 in 16,542 (body), so sizes must be exact. Five fixes made them exact:

- Specialising impls print alike: Vec's `SpecExtend` for `slice::Iter` is 11 for Copy types
  and 5 otherwise. `-Zdump-mono-stats` instantiation counts split them.
- MIR headers print trimmed paths (`Stream::connect`) and the mono-item list full ones. Matching
  without type segments merged `Client::connect` with `Stream::connect`, and four `TcpStream`s.
- crossbeam-epoch `Deferred::new` has two inner functions named `call`. Both are kept.
- Drop glue whose dump file name exceeds 255 bytes is guessed by shape (2 to 5). A unit with one
  such item is solved from rustc's total (two items here: 2 and 3).
- Non-drop-glue shims count 1, constructors 2.

The test's corruption controls show that one wrong size changes the partition.

[link.sh](link.sh) links build scripts with `cc` (host and target triples are equal, so cargo
uses the stand-in linker for them too); crates whose dependencies have build scripts need this.

Rule for the fleet: before sweeping "company" users or unit counts, run the tool on the
model at the planned unit count. Read the `show` rows for the functions that must share or
avoid a unit. Then simulate candidates offline: users of an upstream module enlarge its
initial unit, so add or remove their items in a `--dump` file and call `simulate`. Build only
the candidates that the simulation accepts, and keep a design only when the tool's check
against rustc passes. A user count can only be predicted this way when the dump already holds
its items. Build the largest count once (here 24 `vecpad` types) and drop items for smaller
counts. In the work harness, not logged, this predicted that 9 to 14 `vecpad` types at 4 units
separate `rayon::vec` and keep the closure's chain. A 12-type build matched rustc's partition
(992 of 992 items), but the closure grew to 2,610 bytes. Which unit members cause that was not examined.
Simulation picks partitions; it does not say which partition #115 used.

Round 4 negative results, no window changed:

- 0x2951bf0: the designed partition is above. It does not close.
- `bridge_producer_consumer::helper` 0x29f9d30 (808 bytes) in the same model, measured by the
  work harness and not logged: 638 bytes at 4 units `company`, 558 at 5 units `company,vecpad`,
  798 at 2 units, 804 at 8 units. Instruction equality stays at 83 to 96 of 192, against 117 in
  the earlier models. Placement changes its length but not its body.
- Action closure 0x4772530 (1,203 bytes,
  [RE-012-node115-rw-observers](../RE-012-node115-rw-observers/README.md)) on a Linux x86-64
  host with 2 cores: that packet's replay rebuilds 1,212 bytes. The `--locked` replay fails on
  the current main: the [lz4-timing](../RE-012-node115-lz4-timing/Cargo.lock) lock lacks
  `node115-checkpoint-clock-text` and `zmij 1.0.23`. An `--offline` resolution without `--locked`
  was used and not committed. The first seven instructions match, up to the frame of 0x98. From
  the eighth instruction, #115 keeps the third argument (`rdx`) in `r14` and the first in `rbp`.
  The rebuild keeps the first in `r14` and spills `rdx` to `rsp+0x30`. This is a register
  allocation difference from the entry, so the IR differs. No source change was tried.

Status on 2026-12-23: both windows are parked as open and their registered windows are not replaced. The
closest rebuilds are 1,618 bytes with 125 differing bytes (0x2951bf0) and 1,212 bytes (0x4772530). The lz4-timing lock now passes
`cargo metadata --offline --locked` on main, so the 0x4772530 replay no longer needs the unlocked resolution.

## Reproduce

```bash
bash research/work-items/RE-012-node115-tcp-write-polls/reproduce.sh
(cd research/work-items/RE-012-node115-tcp-write-polls && shasum -a 256 -c MANIFEST.sha256)
rm -rf work/wp-body-a work/wp-body-b work/wp-timed-a work/wp-timed-b
python3 -B research/work-items/RE-012-node115-tcp-write-polls/cleanup-tail/probe.py
```

Each `cgusim.log` block starts with its command line (`--dump` writes the fixture, then
`gzip -9n`). Builds go to `work/cgusim-<crate>-<N>` and are removed afterwards.

The write-poll builds need the cached crates.io sources of their two lock files (`cargo fetch`
with `--locked`) and the vendored sources under `src/`. The probe uses only path
dependencies. The test
[tests/test_transport_tcp_write_polls_115.py](../../../tests/test_transport_tcp_write_polls_115.py)
replays the recorded fields offline.
