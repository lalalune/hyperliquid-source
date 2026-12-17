# RE-001 · Record writer cleanup when the flush interval is rejected

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The constructor and regression test come from commit
`224d1a3020521d27d75dfd5ea79575ed3e97e55c` in PR #11149.
This check independently follows the exceptional return from the
[opener](../README.md) using ELF virtual addresses.

The constructor FDE spans `0x14c3b30..0x14c3c86`. It prepares directories
at `0x14c3b51`, stores the empty buffer sentinel `1 << 63` at RSP and
loads the lazy interval through `0x64e0030`. The cell at `0x64efce0`
references the initializer at `0x14c4770`. In the exception table at
`0x172c40` the range `[0x14c3bff, 0x14c3c21)` covers the Once call
at `0x14c3c1b` and lands at `0x14c3c26`. This releases the path when
allocated and calls `0x14c48d0` on the staged option. Negating its
sentinel overflows, so JNO falls through to a return at `0x14c48e6`.
The constructor resumes unwinding without requesting a flush.

In Rust, dropping a completed `Liner` requests a flush that can create
the destination. [RecordWriter::open](../../../../src/node115-base/src/record_writer.rs)
therefore initializes the gate after directory preparation and before
constructing the flush-on-drop stream. The field layout stays unchanged.

## Offline checks

From repository root run

```sh
set -eu
p=research/work-items/RE-001-node115-foundation-record-writer/constructor-unwind
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test record_writer
```

[Static replay](offline.log) checks the cleanup edge, four references,
six instruction sequences without masks and six shifted starts.
[Behavior log](behavior.log) retains diagnostic and result lines from
an independent Rust 1.95.0 test on `d88b82acaeec7ed8801f597c27959318deac9406`
before and after swapping only the two initializers. Each setting ran
in a fresh process. The test caught panic, checked the parent, recorded
file existence, dropped the result and checked existence again. It
stopped at the first failed assertion on the original constructor.
The [regression test](../../../../src/node115-base/tests/record_writer.rs)
covers malformed, negative and NaN settings and a second attempt after
poisoning. The 60-second control kept file creation deferred until drop.

No captured executable ran. These checks establish the selected cleanup
behavior. The parent comparison's size mismatch remains open. No coverage
or component gate change.
