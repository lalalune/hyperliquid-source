# RE-012 #3911 | Large-frame progress at exact read boundaries

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 7f21f18d2f99514a8d8d5c84635931ecb883bada.
Independent implementation in src/node115-frame-stream/src/lib.rs and
tests/progress.rs. This extends the parent replay's excluded large-body case.
The async net-utils reader already has the branch. The offline FrameReader
previously exposed only requests and codec counters.

## Evidence

static.log gives ELF VA disassembly and template bytes. replay.log gives the
two FDE extents, GOT resolutions, descriptors, poll reads and captured arguments.
The RPC poll [0x5ab4390,0x5ab5b4d) and listener [0x2b788e0,0x2b79e2e)
add +0x80 to +0x78 at 0x5ab5543 and 0x2b7983c. Both compare the result
against 0x3d0900 and branch below at 0x5ab5564 and 0x2b7985d. The fallthrough
loads template 0x44e70c inside 0x43460d and calls through 0x64e0ae8
at 0x5ab56b8 or 0x2b799ba. The nested references to +0x30, +0x78 and
+0x58 are interpreted as description, completed body length and announced length.

The packet imports the parent offline interpreter with a process-local 10 MiB
heap. Its scripted boundaries still apply. Additionally assume an initialized
program name, substitute zeroed time storage and inspect the nested arguments
at the print call before returning. No captured execution or native formatting.
polls.tsv columns are reader, size, zero-based poll, body bytes supplied,
outcome, incremental requested wire bytes, and ordered completed/total pairs.
First poll includes a five-byte raw header. An unfinished last poll includes
EOF, represented by a separate Rust eof call. No host sockets or timers.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, GNU objdump 2.42
and the crate lock under rustc 1.95.0, run

```sh
set -eo pipefail
d=research/work-items/RE-012-i3911-frame-reader-replay/large-progress
bash "$d/static.sh" | diff - "$d/static.log"
python3 "$d/replay.py" | diff - "$d/replay.log"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-frame-stream/Cargo.toml
```

The initial replay used --record. before.log used the same Cargo command
with --test progress and the new test against the base library (E0599).
tests.log retains the passing run with the workspace prefix removed.

## Results and limitations

Both readers agree over six scripts each, 24 polls total. All 16 Rust
integration tests pass. Raising and lowering each compare immediate by one
changed the boundary events in all four interpreter-only controls. The short
three-byte tail reports 8,000,003 even in a single feed. An empty pending
poll and EOF after a partial second chunk produce no extra report.
The callback models these numeric events only. The default feed discards them.
No compiler byte comparison, normalization, registration or gate change.
Both catalogue extent mismatches remain. Next check progress ordering against
a terminal compressed-frame error and the LZ4 observer.
