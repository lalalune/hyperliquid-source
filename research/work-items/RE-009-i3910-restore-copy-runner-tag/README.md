# RE-009 #3910 · Restore copies and moves through the #115 shell runner

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. The target was not executed.

## Question

[RE-009-i3910-shell-runner-capture-tags](../RE-009-i3910-shell-runner-capture-tags/README.md)
added `Staging::run_tagged` but left the restore copy on a caller callback:
"Wiring the restore copy to `run_tagged(.., CaptureForcingBuildMode)` is the
next step". Which runner and tag does each restore command reach in #115, and
in what order are names drawn?

## Observations (all checked by [check.py](check.py))

- The EVM restore 0x44681e0 calls the directory copy 0x15028f0 (slot
  `0x64e0a18`) at `0x4468379`, `0x44684dc` and `0x4468700`, each after
  `mov eax, 1` (the `-al` flag).
- 0x15028f0 stores tag 2 at `0x1502a75` and calls the runner 0x1535fd0 (slot
  `0x64e0a20`) at `0x1502a95`.
- The staged write 0x15024a0 draws a name (`0x15024cf`, generator 0x1501360),
  builds the staging path (`0x150252e`, 0x1502f90) and calls the move
  0x1502da0 (slot `0x64e0a00`) at `0x150264b`. The move stores tag 0 at
  `0x1502e81` and calls the same runner at `0x1502e91`.
- The runner draws its own output name at `0x1535ff8` before testing the tag.
- Exact FDEs: `0x15028f0..0x1502b78`, `0x1502da0..0x1502f82`,
  `0x15024a0..0x15026d1`, `0x1535fd0..0x153661e`.

## Inferred semantics

Every restore copy runs `({cp -al src dst}) > {out} 2>&1 && rm {out}` and
forces `build_mode` before the spawn. Every publication move runs
`({mv staged dst}) > /dev/null 2>&1`. Names are drawn in call order: one per
copy, then two per staged write (staged file, then the move's output path).
So a checkpoint-mode restore draws 6 names and a zero-mode restore draws 3.
The output path is inserted unquoted, so a staging base containing a space
makes `/bin/sh` reject the copy text before `cp` runs. A failed copy keeps
its output file with `cp`'s diagnostic.

## Reconstruction

[restore.rs](../../../src/node115-db/src/db_home/restore.rs) gains
`DbHome::run_evm_checkpoint_restore`. It runs the existing restore sequence
with copies through `Staging::run_tagged(.., CaptureForcingBuildMode)` and
staged writes through `Staging::write_bytes_to_file(.., run_discarding)`.
The existing callback entry points are unchanged.

[tests/restore_runner.rs](../../../src/node115-db/tests/restore_runner.rs)
has 5 tests. They run real `/bin/sh`, `cp` and `mv` in a temporary tree:
- checkpoint mode: 6 names, hard-linked live and backup copies, marker,
  height, and empty `shell_rs_out` and staging directories;
- zero mode: 3 names, no checkpoint directory;
- a blocked live copy: `LiveCopy` at 291:88, the exact
  `Shell::wait_inner failed, cmd: (cp -al '…' …) > {out} 2>&1 && rm {out}`
  text, and the kept `cp: …` output;
- a staging base with a space: shell syntax failure, no copy, no stray
  redirection file;
- a failed height move: the exact tag-0 text, kept in `RestoreWrites`
  (not fatal), no output file, and the staged file left behind.

## Evidence

Change types: non-ui

[offline.log](offline.log) is the actual output:
- the target digest and `check.py`: 14 instruction anchors, 5 RELATIVE
  slots and 4 exact FDEs. There are 14 one-bit controls and 5 moved-slot
  controls, each reported exactly once.
- node115-db `--lib` (27), `restore_runner` (5), `restore` (14),
  `restore_publication` (5), `shell_runner` (8), `shell_runner_capture` (7),
  `file_publication` (12) and `db_home_maintenance_restore_emulation_115` (2),
  all passing under an empty `CARGO_HOME`, `--offline --locked`, rustc 1.95.0.
- three source mutants (copies with tag 0, moves through `execute`, copies
  bypassing the runner). Each fails the new suite with exit 101.

```sh
d=research/work-items/RE-009-i3910-restore-copy-runner-tag
python3 $d/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-db/Cargo.toml --test restore_runner --test restore
```

## Not claimed

- No byte match and no gate or progress change.
- hl-node does not yet call `run_evm_checkpoint_restore`. The caller that
  reaches 0x44681e0 from startup is not wired here.
- The LZ4 preflight (tag 2 or 0) and the other four slot `0x64e0a20`
  callers stay unclassified.
