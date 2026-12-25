# RE-010 #3924 claimRewards rotation cleanup

Action-dispatch, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At 5ac771cdb4de846e7784ec4c335084955a6bb3cb replacing a projected backend
simply discarded pending bytes. MIT Rust LedgerBackend::retire in
src/node115-claim-rewards/writer.rs now models the outgoing backend
separately. Connecting it to the rotation caller remains open.

## Reproduce

Linux x86-64, repository root, locked crate, GNU readelf 2.42. Python,
Capstone and Rust versions are in static.log. Only the independent Rust
runs. Inputs are synthetic and no real file handle is used.

~~~sh
d=research/work-items/RE-010-node115-claim-rewards-source; c=src/node115-claim-rewards; n=artifacts/node/115/hl-node;
set -eo pipefail
for mode in '' --release; do cargo test --locked --offline --manifest-path $c/Cargo.toml $mode; done
python3 -B $d/verify.py | diff $d/verification.json -
for x in immediate-writer writer-rotation rolling-ledger backend-prepare lazy-buffer post-flush line-submit flush-deadline; do
  echo $x; python3 -B $d/$x/replay.py | diff $d/$x/static.log -
done
for x in . backend-prepare lazy-buffer post-flush line-submit flush-deadline; do sha256sum -c --quiet $d/$x/MANIFEST.sha256; done
p=$d/rotation-close
python3 -B $p/replay.py | diff $p/static.log -
sha256sum -c $p/MANIFEST.sha256
~~~

## Evidence

static.log includes complete FDE disassembly with ELF VAs. After preparation
at 0x4e3c663 and before replacement stores, 0x4e3c66c calls
[0x4e507b0,0x4e50885). It obtains even a lazy buffer and calls 0x1533e80,
disposing of errors at 0x4e507d8. The present buffer at +24 goes to
[0x582c410,0x582c5ca) before close via 0x64dfe78. The second loop skips
writing or empty buffers, advances by accepted counts, retries errno 4,
and stops on zero or other error. No third drain precedes close.

The existing foundation comparison RE-001-node115-alt-line-writer-placements
record 44 has 210/213 raw equal bytes. All differences (61..63 inclusive)
are inside its sole remaining PLT32 field at offset 61. Its BufWriter Drop
symbol is consistent with the flags, layout, imported write and errno slots
and CFG above. The target displacement resolves to 0x582c410. This observes
the referent without independently predicting its placement. No new masks
or registry credit. A standalone optimized Rust BufWriter<File> disposal
experiment inlined the operation and yielded no separate matching body.

## Results and limitations

tests.log covers both profiles and prior replays. The first complete run
passed, a redundant rerun timed out partway through the same replays.
Both builds match 4375/4375 open, suffix and close traces for lazy or
0..5 pending bytes and four scripted responses followed by full progress.
Removing retry, restarting at zero, skipping lazy open and stopping on
second-pass EINTR change 1916, 356, 625 and 432 traces respectively.
Normal returns and valid counts only. Flag timing inside a syscall,
exceptions, allocator and kernel effects, exact helper identity and
whole-node equivalence remain open. No gate requested.
