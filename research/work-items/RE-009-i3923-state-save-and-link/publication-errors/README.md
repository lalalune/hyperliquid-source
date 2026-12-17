# RE-009 #3923 · ABCI publication error cleanup

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does the caller release a failed link result before the warning, and what
happens to a directory error on unwind?

Main `9d47a27d8c659bb2397dcff940dcbfe58876e2c4` and the recheck
`e6455bb84316614bf463569c1ab8ddd13a84aae9` have identical ABCI sources.
Review #11149 `7adac285933c50483f273e3400e0e67514ae64f7` retains the same
`state/save_link.rs` and tests but adds a second publisher for these same
three ranges. Inspected only via `git show` on that revision under
`src/node115-abci/` for `src/state.rs`, `src/state/{publication,save_link}.rs`
and `tests/{snapshot_publication,state_save_and_link}.rs`. Its extra tests
exercise the parallel API. Main's borrowed string errors cannot expose
deferred destruction. This change instruments only main's existing tests.

## Observations

[target.txt](target.txt) contains selected ELF VA instructions, FDE index
rows, relative relocations and the live language-specific data area (LSDA).
The parent packet identifies the helper roles. In each range the call via
0x64e4f38 resolves to 0x38d7f20. Zero RAX skips eight bytes. Otherwise the
caller passes RAX as RDI and calls through the first table slot at
0x22ed34a, 0x5485bba or 0x54860da. Both paths join before the clock call
via 0x64e0990 and the subsequent warning via 0x64e0ae8.

In the live copy, a nonzero directory result branches at 0x22ed319 to
0x22ed599, which saves it at rsp+0x50 before the unwrap failure call at
0x22ed5bd. The LSDA at 0x20c058 uses ULEB128 call-site entries (01).
Entry `ae 07 25 da 08 00` covers offsets [0x3ae,0x3d3) from 0x22ed1f0,
including that call at +0x3cd. Its cleanup landing pad at +0x45a
(0x22ed64a) reloads rsp+0x50 and calls through the first slot at 0x22ed655.

## Interpretation and controls

Model these indirect calls as destruction of the respective owned errors.
The event sequences require exactly one release before reporting on link
failure and one on directory unwind with no link or report. [tests.txt](tests.txt)
records test output in both trees. Both pass 2/2 on unchanged production
code. A temporary named binding holds the link result until scope exit.
The base accepts it (2/2), while the revised suite rejects it (1/2) with
the log and drop reversed. The directory control still passes.

## Reproduce from repository root

Use the existing #115 FDE index (`make fde-index`), GNU binutils 2.42 and
installed stable rustc 1.97.1 (8bab26f4f), cargo 1.97.1 (c980f4866).
Doctor reported pinned 1.95.0 absent. These are offline behavioral tests.
Run the following in the base and updated trees. The rustc control exposes
only main's save_link module at the original import path under ignored work/.

```sh
mkdir -p work/w8
CARGO_TARGET_DIR=work/w8/target cargo +stable test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_save_and_link -- --test-threads=1
w=work/w8
sed 's/let _ = R::link_file/let _held_link = R::link_file/' src/node115-abci/src/state/save_link.rs > "$w/save_link.rs"
echo 'pub mod save_link; pub mod state { pub use crate::save_link; }' > "$w/control.rs"
rustc +stable --edition=2024 --crate-name node115_abci --crate-type rlib "$w/control.rs" --out-dir "$w"
rustc +stable --edition=2024 --test src/node115-abci/tests/state_save_and_link.rs --extern node115_abci="$w/libnode115_abci.rlib" -o "$w/control"
"$w/control" --test-threads=1
```

Static output commands follow.

```sh
b=artifacts/node/115/hl-node
sha256sum "$b"
grep -E '^0x(22ed1f0|5485a60|5485f80)\b' work/index/node-115-fde.tsv
readelf -Wr "$b" | grep -E '^000000000(64df6a0|64e4f38|64e0990|64e0ae8|64e09e0) '
for start in 0x22ed1f0 0x5485a60 0x5485f80; do
  objdump -d -Mintel --start-address=$start --stop-address=$((start+0x300)) "$b" |
    grep -E -A7 '# 64e4f38 '
  objdump -d -Mintel --start-address=$start --stop-address=$((start+0x300)) "$b" |
    grep '# 64e0ae8 '
done
objdump -d -Mintel --start-address=0x22ed310 --stop-address=0x22ed31f "$b"
objdump -d -Mintel --start-address=0x22ed599 --stop-address=0x22ed5c5 "$b"
objdump -s --start-address=0x20c058 --stop-address=0x20c098 "$b"
objdump -d -Mintel --start-address=0x22ed64a --stop-address=0x22ed657 "$b"
```

No captured execution, byte comparison, normalization or gate change.
The dynamic destructor targets, filesystem effects and cleanup of writer
outputs remain unverified here. Next trace the concrete error vtables from
the return paths of 0x38d7f20.
