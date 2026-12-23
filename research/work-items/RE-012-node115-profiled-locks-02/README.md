# RE-012 · #3927 · Six readers and three writers of the profiled reader-writer lock

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; addresses are linked ELF virtual addresses. Partial
identity evidence, no gate change. Continues
[RE-012-node115-profiled-reads-01](../RE-012-node115-profiled-reads-01/README.md).

## Result

| FDE | Bytes | Raw equal | Work under the lock |
|---|---:|---:|---|
| 0x2a5ac50 | 1,527 | 1,329 | state inequality: 0x2e3bd90, then 0x246d490 three times |
| 0x4fc5780 | 1,508 | 1,317 | clone of the byte buffer at the start of a 0x68-byte state |
| 0x4fbebe0 | 1,675 | 1,470 | IPv4 membership in a watched list |
| 0x4fc72a0 | 1,752 | 1,539 | watched filter query 0x4d566f0 for one IPv4 address |
| 0x4fbfa10 | 1,867 | 1,655 | watched filter call 0x4d56d10 for a 20-byte user |
| 0x4fbf270 | 1,947 | 1,729 | watched filter query 0x4d56a00 with a pending list |
| 0x4fccd50 | 1,145 | 980 | 0x4de2560 on a 0x38-byte map (write lock) |
| 0x2a5cc50 | 1,184 | 1,008 | replacement of one shared pointer (write lock) |
| 0x2a5c2e0 | 1,280 | 1,097 | replacement of a vector of 0x78-byte rows (write lock) |

All nine complete FDE ranges, 13,885 bytes, equal the compiled bodies outside
actual object relocations. Every field resolves to the one address bound to
its symbol in [cases.json](cases.json); read-only data is compared by content.
Unwind programs and exception tables are identical.

## What the bytes determine

- The writer stamp is exchanged before the exclusive lock is taken (nanoseconds
  since the tracking origin, at least 1) and exchanged with zero afterwards. The
  write sampling flag is at +0x3f8; the read one is at +0x6a0.
- The recorder at +0x28 is a byte mutex over the samples at +0x30. A writer
  releases the lock, then locks this mutex and calls the drain 0x47718a0.
- 0x2a5cc50 stores the captured pointer after it has read the enabling flag, so
  the flag is read before the write closure is moved.
- A writer receives only its captures by reference; the unused 24-byte site is
  not copied. The closure is reached from another codegen unit, since a caller
  in the same unit would pass the two words in registers.
- 0x4fbebe0, 0x4fc72a0, 0x4fbfa10 and 0x4fbf270 inline one accessor of a watched
  file value. If the last load failed it writes the message `Last load of
  FileModTimeTracker failed: ` with the error through 0x150b310, location
  `base/src/file_mod_time_tracker.rs:62:13`, and then uses the old value.
- The accessor finds the value at +0x18 and the error directly after it: at
  +0x50 for the 0x38-byte filter and at +0x68 for the 0x50-byte list.
- 0x4d566f0 and 0x4d56a00 have three results. 0x4fc72a0 maps the undecided one
  to false. 0x4fbf270 instead appends the 20-byte user and one 32-bit word to a
  vector and returns a caller-supplied flag.
- 0x4fbfa10 passes the byte at +0xb9a of a boxed configuration.

## Assumptions and models

Callee bodies, the drain, the message writer and the two lazy statics are
placeholders. Names of states and results are descriptive, and the 32-bit word
of the pending list has no established meaning. `outside` in the harness calls
the writer closures through a function pointer only to reproduce their calling
convention. `component` follows the function inventory where it names one; it
lists the rest as standard library code and these are credited to node-runtime.
Vtable and location fields are bound by address, not compared by content.

## Controls

`verify.py --controls` rejects, for each of the nine functions, a flipped fixed
bit, a removed relocation, exchanged symbols of two indirect fields, a changed
exception table, a changed unwind program, a changed constant and a shortened
body. Harness tests run only the probe: results on the untracked and tracked
paths, with and without a load error, all three query results, reference counts
after a replacement, and release of both lock kinds on unwinding.

## Reproduce

rustc 1.95.0, edition 2024, opt-level 3, ThinLTO, 16 codegen units, overflow
checks, vendored path dependencies, no network.

```sh
p=research/work-items/RE-012-node115-profiled-locks-02
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml" --target-dir work/pr-test
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/verify.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[records.json](records.json) holds fields, bindings, unwind programs and
exception tables; [bodies.bin](bodies.bin) the compiled bodies in table order.

## Remaining gaps

The queries 0x4d566f0, 0x4d56a00 and 0x4d56d10 are not compared. Writers with a
result and a call counter (0x4fcac10, 0x2a5d0f0, 0x4fcb590) are open, as is
linked placement.

## Owner correction (info-api lead, issue 3921, 2026-12-23)

0x2a5ac50 moves to consensus (cases.json, records.json and the registry shard). The component first came from an older
info-api inventory. The caller walk in RE-001-node115-function-owners/info_api_moves.py (HOP_MOVES) shows that each
closure is called only from a generic foundation lock wrapper, whose callers have proved own-Location owners outside
info-api. Bytes, relocations and records are otherwise unchanged; the replay below still verifies.
