# RE-009 #3910 · Which error does the core hub destroy?

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Before](before.log) on 9aaa9f4cd0497d05627f5e1d6c8b3dc4e164bd8a
records the open question from cfb528ed8805eda2ece5f859b5f8181703e610d4.
Rechecked on 64c74a60e015e241b544dfcd921e25c16c539f62.
[RE-012](../../RE-012-path-error-handler-115/README.md) identifies an
owned error in the temporary-path factory. Here the new link is from
the DB hub's returned parent error through its unwrap landing pad to
that concrete destructor.

## Evidence

Change types: non-ui

Proof of change: [Trace](trace.log) uses original ELF VAs in hex.
Follow only the directory creation failure with a normally constructed
wrapper and an unwinding unwrap. At 4e33fdc slot 64e0028 reaches
15020f0. Starting with the selected pair in R14/RBX, the false probe
at 150217e leads to creation via 64e0940 → 5c8f4c0 with mode 1ff and
flag 1. Nonzero RAX at 15021a0 branches to 15021af. The wrapper receives
the saved pair by address and the original error in RSI.

1500b90 saves that error at +8. Its aligned stack argument at +10
selects the even arm of 150d950 under the SysV ABI. 14cbdd0 passes
the formatted record and auxiliary data to 14cc590. The latter stores
63fa198 at stack offset zero, requests 50 hex bytes and copies the
first vector including that pointer into the nonnull allocation.
1500bd2 preserves the result in RBX across 150c590 on the original
error. Both returns propagate the allocation in RAX.

4e33fe5 branches to 4e341b0, saving the pointer at stack+28.
The LSDA at 37c9c4 maps the unwrap return PC minus one to 4e34240,
action zero. 4e34243 reloads the pointer into RDI and dereferences it.
The first slot called at 4e3424b resolves by RELATIVE addend to
**14cb790**. On normal cleanup it checks auxiliary tag 2, releases
the message if capacity at +38 is nonzero, then tail-jumps to
635de30 with the enclosing pointer and size 80 decimal. Return to
4e3424d resumes at 4e34276 for path cleanup before input cleanup.
Thus the hub owns the formatted error independently of the original
I/O error. This assumes returning cleanup helpers and intact objects.

Test results: [Checker](check.py) decodes seven FDE ranges, printing
selected intervals. It checks critical instructions, six RELATIVE
bindings and the LSDA row independently of objdump text. Six in-memory
single-bit controls after digest verification were rejected. The
[offline Rust test](offline.log) hits Linux ENOTDIR with a regular file
above the selected parent. It checks the diagnostic excludes the leaf,
the blocker survives and the modeled drops occur in order.

Runtime logs: [Before](before.log), [static result](trace.log),
[fixture](offline.log). The existing hub library build failed offline
with missing tikv-jemallocator (checkout prefix removed from the log).

```sh
cargo +1.95.0 build --offline --locked --lib --manifest-path research/work-items/RE-009-node115-db-hub-ownership/Cargo.toml --target-dir work/parent7
```

Replay from repository root after make index fde-index.

```sh
set -eu
p=research/work-items/RE-009-node115-db-parent-unwind/parent
readelf -SW artifacts/node/115/hl-node | grep -E '\.text |\.rela.dyn|\.gcc_except'
for opt in '' -O; do
  python3 $opt "$p/check.py" > work/check7
  cmp "$p/trace.log" work/check7
done
rustc +1.95.0 --edition=2024 -Dwarnings "$p/probe.rs" -o work/probe7
{
  echo 'RE-009 #3910 #115'
  sha256sum artifacts/node/115/hl-node
  rustc +1.95.0 --version
  work/probe7 "$(mktemp -d work/fixture7.XXXXXX)"
} > work/result7
cmp "$p/offline.log" work/result7
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The standalone probe uses a boxed message and lifetime markers. It
cannot validate the captured layout or actual allocator behavior.
No captured execution, object comparison, masks or gate claim. Next
trace the original error encoding returned by 5c8f4c0 for a blocked
ancestor.

The archived output includes tool versions. For a byte-for-byte replay
use the listed versions. With a different toolchain compare the version
headers separately and check every instruction and result.
