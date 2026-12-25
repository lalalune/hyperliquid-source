# RE-009 #3910 storage · second checkpoint copy preflight

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Resumed on b7ea1963d4d23c489f9770ad7a315e2ce60c8ac5. The old
src/node115-db/src/db_home.rs SHA-256 was d368d973eac10740dbfd9b2e0891723b8dce6f9a8ee0f8a7a5a4cd35fd14802f.

## Evidence

The restore-metadata trace and checks.sh bind ELF VA extents
[0x44681e0,0x4468b62), [0x15028f0,0x1502b78), [0x1500a60,0x1500b83)
and [0x1500d20,0x1500e43). See target.log for the selected instructions,
bytes and RELATIVE slots. After the typed marker formatter, 0x4468494
calls 0x1500d20. True at 0x44684b4 skips to 0x4468643. Otherwise
0x44684dc calls 0x15028f0 with the historical source and flag 1.
The directory check at 0x1502920 branches on failure to 0x1502aeb.
At 0x15029b7 the same predicate guards recursive directory creation
on the parent path. Both predicates call slot 0x64e0930 twice on
first success. Only the second result supplies the mode bits tested
against 0x8000 (file) or 0x4000 (directory).

## Implementation and comparison

DbHome::prepare_checkpoint_backup now uses the existing shared predicates,
owner initializer and restore parent preparation. The separate destination
collision check remains a local safeguard. The probe redirects only the
reconstructed executable's statx calls to real synthetic paths. Cases 1–4
(marker) and 5–8 (source) respectively remove or swap the second lookup,
then remove or swap the first. Cases 9–11 vary the second parent lookup
(absent, file, unchanged). A third read in 9–10 comes from Rust's mkdir
fallback on an existing directory. This count is host-specific.

before.log retains the interrupted run's negative control. Six decisions
changed (1,2,4,5,6,8). Two of eleven rows previously matched both count
and decision. All eleven pass in after.log. checks.log includes the
redirect and mutation controls and debug and release test summaries.

## Reproduce

From repository root, Linux x86-64, GNU binutils 2.42, Python 3.12.3,
Capstone 5.0.7 and Rust 1.95.0 with the crate lockfile, run

```sh
p=research/work-items/RE-009-second-checkpoint-copy-115/guarded-preflight
bash "$p/target.sh" | diff - "$p/target.log"
bash "$p/run.sh" | diff - "$p/after.log"
bash "$p/checks.sh"
```

For the failing control use the same probe with the old db_home.rs in
a separate checkout. Only offline Rust fixtures run, including host cp
in checkpoint_backup. No captured execution. Target dump strips symbol
annotations and trailing spaces. No compiled identity comparison, masks,
registration or gate requested. Error text on source rejection remains
to be matched. Concurrency after command preparation and durability are open.
