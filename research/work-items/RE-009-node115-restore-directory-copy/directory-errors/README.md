# RE-009 #3910 · Restore directory creation failures

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested from `9be227c96ad9a8b1959f07e9d694b50882538ff9`.
The base restore-copy library SHA-256 is
`08881571b6bddffff066b5f6b4780bfbea90deabbd3c0e0f99b74b0bde3850c1`.

## Which directory is reported?

[Static excerpts](target.log) use ELF virtual addresses. The live home
RBX/R12 is saved at rsp+8/+16 before the test at 0x44682ad. On a miss,
0x44682cf calls 0x5c8f4c0 with mode 0777 and recursive flag 1. Nonzero
RAX branches to 0x446897c, passing the saved slice and error to 0x1500b90
before the first copy at 0x4468379.

Both copies call through 0x64e0a18 to 0x15028f0. For the second call
at 0x44684dc, source rejection at 0x1502928 precedes the
[parent walk](../README.md). The accepted parent at 0x1502ac6 becomes
R14/R13. After the directory test at 0x15029b7, creation at 0x15029d9
uses the same slot and options. Failure at 0x1502adc passes the parent
and error to the same formatter. The two arguments at 0x1500b9a and
0x1500bb0 and compact template at 0x431532 give `ensure_dirs {dir}: {error}`.
The formatter [cleans up the input](../../RE-009-node115-db-parent-unwind/parent/README.md)
at 0x1500bda.

## Rust caller contract

Keeping the original cause is an offline API choice following
`SidecarCopyError` in `src/node115-db/src/db_home/restore.rs`.
`prepare_evm_restore_command` forwards the first result. Both preparations
propagate via `?` in `restore_evm_checkpoint_staged`, as does the restore in
`rocksdb-checkpoint/owned.rs` (`OwnedHome::from_checkpoint`). No in-tree
caller checked a direct OS code for either preparation. The retry test
checks a different operation and the sidecar test inspects its cause.
The wrapper retains the kind. Its own `raw_os_error()` is None on this
fixture. Downcasting `Error::source()` recovers the original error including
its OS code. Native error layout, non-UTF-8 fallback and source rejection
text remain open. Next trace the source diagnostic at 0x1502aeb.

## Evidence

Change types: non-ui

Proof of change: A file blocks directory creation. An absent source wins
only on the checkpoint path. Once the source exists the checkpoint error
names its parent. Both failures leave the file intact.

Test results: [Original negative](original.log) retained verbatim from
local `e057c09dff514d59b1209c4109600bb56b46181c`. The extended test
[failed on main](before.log) on both messages and [failed on that local
revision](previous.log) on the missing cause (both exit 101).
[Revised test](after.log) passed. [Suites](suite.log) passed 4 restore-copy
and 27 DB tests on installed stable 1.97.1 (1.95.0 unavailable).

Runtime logs: From repository root, use synthetic fixtures and host tools
only. For each negative run copy Cargo.toml, Cargo.lock and the revised
test into a separate crate under work/3910, use the indicated revision's
src/lib.rs and a separate target directory, then run the same focused
command there. Temporary copy-errors paths are replaced by <root> and
trailing whitespace removed. No captured execution or byte credit.

```sh
d=src/node115-owned-db-open/restore-copy
w=work/3910
export TMPDIR="$PWD/$w/tmp" CARGO_TARGET_DIR="$PWD/$w/target"
mkdir -p "$TMPDIR"
rustfmt +stable --check --edition 2024 "$d/src/lib.rs" "$d/tests/directory_errors.rs"
cargo +stable test -q --offline --locked --manifest-path "$d/Cargo.toml" --test directory_errors
cargo +stable test -q --offline --locked --manifest-path "$d/Cargo.toml"
cargo +stable test -q --offline --locked --manifest-path src/node115-db/Cargo.toml --test restore --test restore_publication --test integration
rg -n 'prepare_first_copy|prepare_checkpoint_copy|prepare_evm_restore_command|restore_evm_checkpoint|raw_os_error\(' src/node115-{db,owned-db-open} -g '*.rs'
b=artifacts/node/115/hl-node
sha256sum "$b"
rustc +stable -V
cargo +stable -V
objdump --version | head -1
readelf -rW "$b" | grep -E '^000000000(64e0940|64e0928|64e0a18|64df4b0|64e0938|64e09b0|64dfca8) '
for span in 446829d:44682de 446897c:4468989 446836d:446837f 44684ba:44684e2 1502904:150292e 1502958:15029e8 1502ac6:1502ad5 1502adc:1502aeb 1500b90:1500be8; do
  objdump -d -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" | grep '^ ' | sed 's/ <.*//;s/[[:space:]]*$//'
done
objdump -s --start-address=0x431532 --stop-address=0x431545 "$b"
```
