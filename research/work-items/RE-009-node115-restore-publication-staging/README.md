# RE-009: #115 restore marker and height publication (staged write, external mv, no sync)

- Component ID: RE-009 storage and snapshots (issue #3910)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: working tree on `3a59f1671` (origin/main when checked)
- Claim status: observation for the extents, instruction and data facts, call
  inventories, interpreted vectors and image-wide reference counts; inference for
  durability and for what the external `mv` does; unresolved items are listed below.
- Scope included and excluded: the publication step of the EVM checkpoint restore
  `0x44681e0`. This covers the completion marker (`0x1505a50`), the copied height
  (`0x422f320`), the shared writer `0x15024a0` with its staging path, error
  constructors and move helper `0x1502da0`, and the sync and rename sites of the whole
  image, plus the wait-status branch of the shell runner `0x1535fd0`. Excluded: the
  rest of the runner, `/bin/sh` and the `mv` program; the name source `0x1501360`;
  how the global `0x64f06c0` is initialized; the copy steps (prior packets); opening
  and validating the restored state.

## Reproduce

```sh
python3 -B research/work-items/RE-009-node115-restore-publication-staging/verify.py
cd src/node115-db && cargo +1.95.0 test --offline --locked \
    --test restore --test restore_publication --test file_publication
cd ../.. && python3 -B research/work-items/RE-009-node115-restore-publication-staging/mutations.py
```

Python 3.12.3, Capstone 5.0.7, NumPy 2.3.5, rustc/cargo 1.95.0, Linux 6.8 x86-64.
The script checks the SHA-256, reads the ELF and never runs it. `tools/x86_115.py`
interprets the bytes of `0x1502da0` and `0x1505a50` with every callee replaced by a
logging stub. A plain run must reproduce [records.json](records.json) byte for byte;
`--write` regenerates it. About 45 s and 1 GB RSS. Logs are in [validation.txt](validation.txt).
For the before/after proof, copy [base_proof.rs](base_proof.rs) into
`src/node115-db/tests/` of the base and of this change and run `--test base_proof`.
It uses only the legacy entry points.

## Evidence

Addresses are virtual. `.text` file offset = VA − 0x1000; `.rodata` VA = file offset.
Every extent is an exact FDE (`tools/fde_extents.py`). Instruction facts are checked on
linear-sweep instruction boundaries against every one-bit change of their bytes, all 8 bits
of each byte (`bit_controls`). A mutant may pass only if a rule in `equivalent_rule` shows
that the instruction ignores the flipped bit, and it must then decode to the same
instruction. The rules are REX.B with a RIP-relative operand, REX.X without a SIB byte, REX.R
when ModRM.reg is an opcode extension or absent, REX.W on a byte operation (or a 64-bit
stack, near-branch or `movups` form), and the direction bit when ModRM.reg and r/m name the
same register. Any other accepted mutant fails the run. A `slot` fact requires the near call
`ff /2`: Capstone 5.0.7 prints the far call `ff /3` as `call` with the same id and operand
fields. Data facts are exact byte comparisons. The sidecar, mode-one admission and row-source
packets use the same checker.

### Observations

| Body (FDE) | Binary-backed behaviour |
| --- | --- |
| restore `0x44681e0..0x4468b62` | Marker through slot `0x64e09e0` → `0x1505a50` at `0x446851e`; the error is disposed by `call [rcx]` at `0x446852f`. Height path: pointer slot `0x648b880` (20 bytes `cp_checkpoint_height` at `0x7d2284`) at `0x446873d`, template `0x43aa84` = `{}/{}`; `call 0x422f320` at `0x446878f`, error disposed at `0x446879f`. |
| value writer `0x422f320..0x422f662` | `/dev/null` (length 9, `movabs` + `xor rcx, 0x6c`) returns success without writing; extension `rmp` (`0x4659e5`) → `0x3d517e0`; otherwise decimal `0x4301950`. `0x15020f0` at `0x422f510`; `jne 0x422f53b` skips the write on error; `0x15024a0` at `0x422f532`. |
| marker `0x1505a50..0x1505b69` | Regular-file test `0x1500d20`: true returns 0 at once. Otherwise parent component (tags 7–9 via `add al, 0xf9; cmp al, 3`), UTF-8 check `0x16815e0` (else the whole path), `is_dir` `0x1500a60`, `DirBuilder` mode `0x1ff` recursive at `0x5c8f4c0`, error `0x1500b90` (`ensure_dirs {}: {}`, `0x431532`). Then `0x15024a0` with pointer 1, length 0. |
| writer `0x15024a0..0x15026d1` | Ordered calls (deallocator `0x635de30` and `_Unwind_Resume` omitted): name `0x1501360`; format `0x141e3a0` with `fu_write_string_to_file_tmp/{}` (`0x44b7f0`); staging path `0x1502f90`; `std::fs::write` `0x5ca5110`; on error `0x15026e0` (`write_bytes_to_file {}, {}: {}`, `0x43caba`) and return; destination parent preparation (`0x5cab560`, `0x5c8e8c0`, `0x16815e0`, `0x1500a60`, `0x5c8f4c0`, `0x1500b90`); move `0x1502da0`. No unlink, unlinkat, remove, rmdir or `0x5ca0ef0` call here or in the move. |
| staging `0x1502f90..0x1503323` | Base = global `0x64f06c0` (slot `0x64e0918`) + `0x18`. `{}/{}/{}` with `tmp` (`0x465a0e`, length 3) (`0x440e47`); fallback `/tmp/{}` (`0x438859`) over the whole primary path. `0x16929b0` renders `{base}/hyperliquid_data` → `/evm_db_hub_slow` from the same field (`0x44d722`, `0x43dde9`). |
| move `0x1502da0..0x1502f82` | Metadata of the staged path (slot `0x64e0930` → `0x5c9c810`; `cmp dword [rsp+0x30], 2` = error). On success, exactly three slices — `mv` (`0x465a0c`, length 2), staged, destination — go to renderer `0x15b0450` with flag 0. Options with tag byte 0 at `rsp+0xf8` go to runner slot `0x64e0a20` → `0x1535fd0`. |
| runner `0x1535fd0..0x153661e` (wait branch only) | `call 0x5c94a80` at `0x15362fa` (std child wait; its FDE `0x5c94a80..0x5c94bb0` calls the `waitpid` import at `0x5c94aee`). On a successful wait, `mov ebx, [rsp+0x24]` at `0x15363b6` takes the raw status; `test ebx, ebx; jne 0x15364f5` at `0x1536403` sends any nonzero status to `Shell::wait_inner failed, cmd: {}` (`0x4345c9`, `lea` at `0x1536511`), which the runner returns. |
| staging, both preparations failing | Every preparation (`0x1505a50`, `0x15024a0`, both in `0x1502f90`) uses the whole path when `0x16815e0` reports invalid UTF-8 (`cmp dword [rsp+8], 1` at `0x1505add`, `0x15025e2`, `0x15030b8`, `0x15031bb`) and creates with mode `0x1ff`, recursive (`0x1505b04`, `0x150260d`, `0x15030e7`, `0x15031e6`). In `0x1502f90` a second creation error is made at `0x1503211`, dropped at `0x150321c`, the fallback is freed, the first error is dropped at `0x1503239`, and `0x150323b` returns the primary. In `0x1505a50` a creation error takes `jne 0x1505b5a` at `0x1505b25` to `0x1500b90` and returns before the call of `0x15024a0`. |

Interpreted vectors (`emulation` in records.json):

| Case | Native sequence and result |
| --- | --- |
| move succeeds | metadata(staged) → 0xb0-byte result copy → render(0, [`mv`, staged, destination]) → run(tag 0) → free text → 0 |
| runner fails | same, runner error returned unchanged after the free |
| renderer fails | metadata → render error → `0x14cca10` → returned; no run |
| staged file missing | metadata error dropped by `0x150c590`; `mv {}` (`0x446b0f`) rendered through `{}` (`0x43b857`) and `0x141e3a0`; `0x14cbdd0`; no run |
| empty rendered text | run, no free |
| marker is a regular file | only the regular-file test; returns 0 |
| parent exists / created / creation fails | parent test, then `0x15024a0(1, 0, path)` / mkdir(0x1ff, recursive) then write / `ensure_dirs` error returned without a write |
| no parent component, or non-UTF-8 parent | the directory test uses the whole path, then the write |

Five one-byte patches change these vectors as predicted. They cover the runner tag, the
`mv` length, the metadata error tag, the empty-span length and the regular-file branch.

Image-wide sync and rename sites: of the sync/rename names checked, only `fsync`,
`fdatasync` and `rename` are imported. `fsync`/`fdatasync` have 9 call sites in 8 bodies
(`0x6019580`, `0x6019690`, `0x6019d40`, `0x6019e90`, `0x601a370` twice, `0x601ec20`,
`0x6023420`, `0x6023560`). Those bodies cite RocksDB literals such as `While fdatasync`
and `While fsync`. Each body is referenced only by one relocated slot in
`0x64d0fe0..0x64d11f8`. One more reference, a `lea` of `0x6019580` at `0x601ec4a`,
is compared with a vtable entry.
`rename` is called by Rust std bodies `0x5c80650`, `0x5c81470` and `0x5c9c520` (slot
`0x64eaf38`) and by C++ bodies `0x5ffdae0` and `0x6004240`.

Reachability from the roots `0x1505a50`, `0x422f320` and `0x15024a0` follows direct
branches, relocated and import slots and materialized FDE-start addresses. It reaches
935 functions and 120 imports. None of them is a sync/rename import, one of the 13 bodies
above or a function that references them. Not followed: 176 register calls, 192 memory
calls, 67 register jumps, 1 memory jump and 2 branches through unrelocated RIP slots. One
target, `0x63f0960`, has no FDE; it is a straight-line leaf.

`cp_checkpoint_height` is written and never read. `cp_checkpoint` occurs once in the
file (`0x7d2284`), one relocated pointer holds it (`0x648b880`, length 20 at
`0x648b888`), and one instruction references that pointer (`0x446873d`).

### Inferences

- Publication never syncs the staged file, its directory or the destination directory.
  This holds within the reachability bound above, which leaves indirect dispatch open.
  Any atomicity comes from the external `mv`: a rename on one filesystem, copy and
  unlink across filesystems, e.g. after the `/tmp/` staging fallback. The node itself
  never calls `rename` here. This contradicts the name "rename" for `0x1502da0` in
  [abci-state-save-generic-115](../abci-state-save-generic-115/README.md).
- Interrupted write: after the staged write succeeds, any failure leaves the staged file
  under `{base}/tmp/fu_write_string_to_file_tmp/`. The causes are parent preparation,
  metadata, rendering, the runner or `mv` itself. A failed staged write changes nothing
  at the destination. The restore drops both errors and continues. Without a marker, a
  later restore of the same row repeats the second `cp -al` into the existing directory
  and nests it ([second copy](../RE-009-second-checkpoint-copy-115/README.md)).
- Rejected file: a regular marker is never rewritten. A directory at the marker path is
  not a regular file, so the staged file is moved into it and the marker stays
  non-regular on every later restore.

### Contradictions (review finding 2, 2026-12-17)

Every reference to `0x1505a50` is the relocated slot `0x64e09e0`; no direct branch or
other RIP-relative operand names the body. Eleven `call [rip + 0x64e09e0]` sites use it
(`marker_callers` in records.json, each with its FDE start): `0x1692e90` in checkpoint
creation `0x1692ca0`, `0x1696b3b` in `0x1696b10`, `0x22ed310` in `0x22ed1f0`, `0x2ad9768`
in `0x2ad7140`, `0x2b27b3b` in `0x2b27960`, `0x2b2b5cb` in `0x2b2b3f0`, `0x2cb11e8` in
`0x2cad9b0`, `0x446851e` in the restore, `0x4468bc9` in `0x4468b70`, `0x5485b80` in
`0x5485a60` and `0x54860a0` in `0x5485f80`. In `0x1692ca0` (FDE `0x1692ca0..0x1692fe9`)
the returned error is dropped through the first entry of its vtable at `0x1692ea1`; both
instructions are facts. The checkpoint-creation marker is therefore published like the
restore marker. A regular file is left alone. Otherwise an empty file is written below the
base with `std::fs::write` (facts `0x5ca5130..0x5ca5153`: write, create, truncate, mode
`0o666`; the stores at `0x5ca513e` and `0x5ca5145` leave `create_new` at `rbp - 0x2b`
clear, so it is never exclusive) and moved with `mv`, so a directory at the marker receives the
file and the call succeeds. These records said otherwise:

| Record | Statement or code | Now |
| --- | --- | --- |
| [abci-state-save-generic-115](../abci-state-save-generic-115/README.md) | names `0x1502da0` "rename" | dated correction appended there (`ba1210f96`) |
| [rocksdb-checkpoint-properties](../RE-009-node115-rocksdb-checkpoint-properties/README.md) README | "The native marker write uses exclusive file creation" | dated correction appended there |
| same packet, probe.rs | a directory at the marker makes the marker result an error | success, one empty file inside the directory, no completed checkpoint |
| [rocksdb-checkpoint lib.rs](../../../src/node115-db/rocksdb-checkpoint/lib.rs) | `fs::File::create_new` for the `0x1692e90` marker | `checkpoint_evm_staged` publishes through `Staging::touch` |
| [rocks_db.rs](../../../src/node115-db/src/rocks_db.rs) `PersistentShardKvStore::create_checkpoint` | both markers through `write_bytes_atomic` (sibling `.tmp`, `sync_all`, `rename`) | documented as fixture-only: a `.kv` store, not #115 publication |
| [db_hub.rs](../../../src/node115-db/src/db_hub.rs) `OfflineDbHub::write_checkpoint_marker` | cites `0x1692ca0`'s `write_bytes_to_file`, writes in place with `fs::write` | documented as fixture-only |

The roles of the other nine callers are not traced here, only their shared publication path.

### Unresolved

How the base field at `0x64f06c0 + 0x18` is initialized. The word drawn by `0x1501360`
([name shape](../RE-012-generated-name-115/README.md)). The `/bin/sh -c` rendering:
quoting failures are not modelled. The 438 unfollowed indirect branches.

## Implementation and comparison

[publish.rs](../../../src/node115-db/src/db_home/publish.rs) holds the independent
model: `ensure_dirs`, `staging_path`, `generated_name`, `Staging::write_bytes_to_file`
and `Staging::touch`. In [restore.rs](../../../src/node115-db/src/db_home/restore.rs)
the marker and height now go through `Staging` instead of the earlier `write_bytes_atomic`.
That writer used a sibling `.tmp`, `sync_all` and `rename`, which #115 does not do.
`restore_evm_checkpoint_staged` takes the base, a name source and separate copy and
publication callbacks. The legacy entry points keep their signatures: they stage below
the home root and run `mv` themselves, so callbacks such as the
[owned restore probe](../RE-009-node115-owned-evm-restore/README.md) still see only `cp`.
Checkpoint creation (review finding 2): `checkpoint_evm` and `checkpoint_evm_at` in
[rocksdb-checkpoint](../../../src/node115-db/rocksdb-checkpoint/lib.rs) publish the typed marker
through `checkpoint_evm_staged`, which calls `Staging::touch` after the shard copy. The
destination home root, or the explicit directory's parent, stands in for the unknown base.
An existing regular marker still yields `None`; any other path yields the touch result.

Deviations: `mv` runs directly, not through `/bin/sh -c`. The nonzero-exit error text
is not the node's. The base is explicit. No rebuilt-object byte comparison is claimed.

Tests use private temporary trees only.

- [file_publication.rs](../../../src/node115-db/tests/file_publication.rs): 11 tests —
  configured base, failed staged write, unprepared destination, existing regular file,
  `/tmp/` fallback, name shape; and (review, 2026-12-17) a touch whose parent cannot be
  created stages nothing and draws no name, a non-UTF-8 parent prepares the whole path,
  created directories have mode `0o777 & !umask`, both preparations failing return the
  primary, and a real `mv` refused with ENAMETOOLONG is an error that keeps the staged
  bytes.
- [restore_publication.rs](../../../src/node115-db/tests/restore_publication.rs): 5 tests —
  ordered `cp`, `cp`, `mv`, `mv` with exact three-element `mv` arguments, the default
  entry points, interrupted marker move, interrupted height move with the `u64::MAX`
  decimal, directory at the marker.
- In [restore.rs](../../../src/node115-db/tests/restore.rs) only
  `marker_and_height_errors_do_not_abort_the_sequence` changed. It now fails the
  publication callback. Its old fixture put directories at both destinations, which
  native `mv` would move the files into.

This builds on [restore height](../RE-009-node115-restore-height/README.md),
[atomic write](../RE-009-atomic-write-115/README.md),
[temp path](../RE-012-temp-path-factory-115/README.md),
[IP config move](../RE-012-node115-ip-config-file/README.md),
[marker writer](../RE-017-node115-evm-marker-writer/README.md),
[directory copy](../RE-009-node115-restore-directory-copy/README.md) and
[file write](../RE-012-file-write-lifecycle-115/README.md).

## Results and limitations

- verify.py: 14/14 FDE extents, 141/141 instruction facts and 15/15 data facts (219
  bytes compared exactly). The 758 instruction bytes give 6,064 one-bit mutants: 5,987
  rejected and 77 equivalent (REX.B with a RIP-relative operand 24, REX.X without a SIB
  byte 41, REX.R without a register 9, direction bit with one register 3). 5/5 move
  vectors, 6/6 marker vectors and 5/5 patch controls matched. It also checks the eleven
  callers of slot `0x64e09e0` (finding 2). (Before the 2026-12-17 review fixes: 11
  extents, 121 + 14 facts, 823 controls; after finding 1: 13 extents, 137 + 15 facts, 932
  controls; then 953. Those counts flipped only bit 0 of each instruction byte and counted
  each data byte once.)
- Rust: the three suites pass 23/23. The full `node115-db` suite passes in debug and
  release (125 passed, 0 failed; 117 before the review tests and concurrent additions).
  A legacy-API proof fails 2/2 on `3a59f1671` (`IsADirectory`, `NotFound`) and passes
  2/2 with the change.
- Mutation controls ([mutations.py](mutations.py)): the unmodified model passes the three
  suites, and each of five one-branch mutations of `publish.rs` fails exactly the test
  for its fact: M3 fallback after two failures (`0x150323b`), M4 UTF-8 filter removed
  (`0x1505add`), M5 mode `0o700` (`0x1505b04`), M8 nonzero status ignored
  (`0x1536403`), M9 touch writes before its own parent preparation (`0x1505b25`).
- Not run: `src/node115-db/rocksdb-checkpoint` and the owned/exact restore probes,
  because `rocksdb =0.21.0` is not in this box's offline registry. The
  [owned restore](../RE-009-node115-owned-evm-restore/README.md) records hold rebuilt
  `restore_evm_checkpoint_with_sleep` bytes from `043140db1`; they need regeneration
  where that crate is available. (2026-12-17, finding 2: run with the crate now cached.
  The rocksdb-checkpoint unit tests pass in debug and release. check.sh passes for the
  properties, exact restore, owned restore, current snapshot and both checkpoint-hash
  packets. The node115-db suite, run by the owned check, passes 126/126 in debug and
  release, and the three suites here 24/24 (ed5f566c9 added a restore test). Only
  `copy_sidecar` is stale in the owned records, after ed5f566c9; see validation.txt.)
- No progress gate is requested. The restore transaction is not closed: opening and
  validating the restored state remain open.

Review correction (2026-12-17): an evidence review of `b316acff9` showed that the
shipped suites still passed under these five mutations, so the README presented
branches as binary-backed that no test pinned. The five tests above, the added runner
and staging facts and the mutation log in [validation.txt](validation.txt) close that
gap. The model code itself did not change.

Review correction (2026-12-17, from the review of the sidecar packet `41d3a7adec`): the
fact controls flipped only bit 0 of each byte, yet this README said every one-bit change
was rejected. With all 8 bits flipped, the slot predicate, which tested only the `call`
mnemonic, the RIP slot and its relocation, accepted the far call `ff1d` in place of
`ff15` at 33 slot facts here, the first at `0x150212e`. The predicate now also requires
ModRM.reg 2 (`near_call`). The sweep covers all 8 bits through `bit_controls`, and the
old data loop, which only checked that a flipped copy differs from the original, became
the exact data byte count. No fact or other record changed.
[checker_controls.py](checker_controls.py) restores each pre-fix rule in memory and must
stop with FAIL; its runs are in [validation.txt](validation.txt).

Next question: after `0x44681e0` returns to `0x434bb4f` (mode 1), which open of
`{home}/EvmState` and which `lt_hashes.json` or marker test admit or reject the
restored state?
