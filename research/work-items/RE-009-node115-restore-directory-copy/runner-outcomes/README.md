# RE-009 #3910 · Copy runner failures at the restore callback

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original baseline and missing API check on `eab23dbdccdd17dfd56e6c80447c571cf26aa565`.
Rechecked proof, mutation and passing suites after refreshing to
`a243da7a18d8258c89cbee0ba02cf35be62aeafe` with the prior directory
creation change present. Static ELF virtual
addresses, no masks. See [instruction and data excerpts](target.log).

## Which statement and which error reach the parent?

The [copy helper](../README.md) puts the rendered command and tag 2
at rsp+0xa0 and calls slot 0x64e0a20 at 0x1502a95. The runner at
0x1535fd0 saves its input at rsp+0x40. The redirection hit at 0x15360ee
selects that input. Otherwise tag 2 selects template 0x466ac0, moving
the formatted String to rsp at 0x1536161. Both paths save the selected
pointer at rsp+0x48 (0x15361cc). Its +8/+16 slice becomes the argument
after `-c` at 0x15361ed..0x1536208. All three diagnostics use this same
slot via 0x1500960. Thus a generated redirect and removal suffix survive
in the error even though they were absent from the original copy text.

| Observed branch | Format arguments |
| --- | --- |
| Spawn tag 1 at 0x1536297 → 0x1536620 | 0x43367f takes statement and I/O error |
| [Wait](../../RE-012-process-wait-115/README.md) tag nonzero at 0x15362ff → 0x15366a0 | 0x438878 takes statement and I/O error |
| Wait tag zero, nonzero dword at 0x1536403 → 0x15364f5 | 0x4345c9 takes only the statement |

All three call 0x153dd10. For the aligned arguments it formats a string
and calls 0x14cbdd0. The first two helpers release the input error after
formatting. The runner preserves the result in R14 across cleanup and
returns it at 0x15360b4. A zero status clears R14D at 0x1536446.
The copy helper saves RAX in RBX across deallocation or skips that call
and returns RAX directly. [Both modes](../../RE-009-node115-restore-mode-dispatch/README.md)
test this value. Live calls 0x4468379 and 0x4468700 branch to 0x446887c
on failure. The checkpoint call 0x44684dc branches to 0x44688e6.
Both pass the error to unwrap with the message at 0x7d3212.

## Evidence

Change types: non-ui

Proof of change: The parent crate now exposes `RestoreCopyOutcome::into_result`
for its existing copy callback. The offline projection uses `io::Error::other`
for the formatted failure and returns early in place of unwinding. The
caller supplies the final statement and outcome. Existing direct command
callbacks are unchanged. The fixture uses symbolic statements and injected
results. No shell interpretation, native error ABI, exact panic, byte match
or gate credit. Next connect the command renderer to the offline callback.

Test results: [Base](base.log) passed eight restore tests. With the new
tests alone [base lacked the adapter](before.log), exit 101. The
[mutated copy](negative.log) failed both new tests, exit 101, confusing
wait with spawn and accepting signal 9. The high-bit input 0x10000 is
a synthetic width control. [Focused](after.log) passed four tests and
[related suites](suite.log) passed 40. Installed stable 1.97.1 used because
the pinned 1.95.0 toolchain was absent. No target execution.

Runtime logs: Run from repository root after `make index fde-index`.
The base run uses the original tests, then add only tests/restore.rs
from this change for the focused negative. Repeat the focused command
with both library changes. Only terminal blank lines removed from logs.

```sh
w=work/w6-parent
d=src/node115-db
export TMPDIR="$PWD/$w/tmp" CARGO_TARGET_DIR="$PWD/$w/target"
mkdir -p "$TMPDIR"
cargo +stable test -q --offline --locked --manifest-path "$d/Cargo.toml" --test restore
cargo +stable test -q --offline --locked --manifest-path "$d/Cargo.toml" --test restore copy_
cargo +stable test -q --offline --locked --manifest-path "$d/Cargo.toml" --test restore --test restore_publication --test integration --test file_publication
rustfmt +stable --edition 2024 --check "$d/src/db_home/restore.rs" "$d/tests/restore.rs"
m="$w/mutant/node115-db"
mkdir -p "$m"
cp -r "$d"/{Cargo.toml,Cargo.lock,src,tests} "$m/"
ln -s "$PWD/$d"/{vendor,rocksdb-checkpoint} "$m/"
for path in "$PWD"/src/node115-*; do
  if [ ! -e "$w/mutant/${path##*/}" ]; then ln -s "$path" "$w/mutant/"; fi
done
sed -i 's/status.into_raw() == 0/status.into_raw() \& 0xff00 == 0/;s/format!("wait error/format!("spawn error/' "$m/src/db_home/restore.rs"
CARGO_TARGET_DIR="$PWD/$w/mutant-target" cargo +stable test -q --offline --locked --manifest-path "$m/Cargo.toml" --test restore copy_
b=artifacts/node/115/hl-node
sha256sum "$b"
rustc +stable -V
cargo +stable -V
objdump --version | head -1
grep -E '^0x(15028f0|1535fd0|1536620|15366a0|44681e0)\b' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E '^000000000(64e0a18|64e0a20|64df4b0|64df720|64df6a0|64df6e8) '
for span in 4468379:4468388 44684dc:44684f5 4468700:446870f 446887c:44688a6 44688e6:4468910 1502a51:1502ac6 1535fe1:1535fed 15360e5:15360fb 1536116:1536120 1536147:153617f 15361cc:153620c 153621c:1536236 1536250:153626e 1536292:15362b5 15362fa:153631c 15363b6:15363ba 1536403:153640b 1536441:1536457 15364f5:1536536 1536625:1536672 15366a5:15366f2 1500960:1500977 153dd10:153dd3c 1536358:15363b6 1536080:15360c9; do
  objdump -d -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" | grep '^ ' | sed 's/ <.*//;s/[[:space:]]*$//'
done
for span in 466ac0:466ae3 43367f:433692 438878:43888a 4345c9:4345eb 7d3212:7d323d; do
  objdump -s --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" | grep '^ ' | sed 's/[[:space:]]*$//'
done
```
