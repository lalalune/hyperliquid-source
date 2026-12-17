# RE-001 | Stream construction on a rejected flush interval

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus local changes.
Static analysis and offline Rust tests. No captured executable was run.

## Observation and implementation

The constructor at `0x14c3b30..0x14c3c86` has 104 decoded indirect calls
through `0x64e0020` in 92 FDEs. The scan covers the six-byte RIP-relative
call form. It includes the three report writers at `0x476f4a0`,
`0x476f710` and `0x476f920`. The constructor prepares the parent through
`0x15020f0`, stages an empty optional buffer and reads the lazy period
at `0x64efce0`. Its successful result stores the path at +0, the
optional buffer at +24, seconds at +56 and an empty timestamp at +64.

All 48 bytes of the exception table at `0x172c40` agree, without masks.
Its third region covers the Once call at `0x14c3c1b` and lands at
`0x14c3c26`. That path releases a nonempty allocation and calls
`0x14c48d0` on the staged buffer. The empty sentinel takes the short
return there. No completed writer's flush runs. The other regions cover
directory preparation, its unwrap, cleanup failures and resume.

The earlier [writer](../RE-012-node115-report-lines/record-before.txt)
constructed a flush-on-drop Liner before evaluating the interval. A
[regression test](../../../src/node115-base/tests/record_writer.rs)
reproduced creation of the destination file while unwinding. The
[production constructor](../../../src/node115-base/src/record_writer.rs)
now initializes the gate first, after directory preparation. The test
checks malformed input, a negative value and NaN in separate processes,
including a second open with a poisoned initializer. It checks the parent
directory exists and neither attempt created the file.

## Comparison scope

The [compiler probe](main.rs) uses a flat construction view with compile-time
offset checks, the production directory helper and a copy of the cadence
module with public access to its period cell. It models construction up to
ownership transfer. The normal drop policy is tested on the operational
writer. The nested operational type and this probe have different code
generation. The prior [writer comparison](../RE-001-node115-foundation-record-writer)
retains its 341-byte result. A nested trial here produced 335 bytes and a
path-first C layout differed even at width 342.

[Records](records.json) contain 280 raw equal bytes and 278 of 278 equal
outside 16 four-byte displacements. The [verifier](verify.py) resolves all
operands, the diagnostic, two source locations, both vtables, the lazy cell,
and six further matching functions. The local directory helper is 209
versus 210 bytes, the initializer is split across a 44-byte wrapper and
a parser and the optional buffer drop is 494 versus 133. See the separate
[buffer comparison](../RE-001-node115-foundation-liner). The allocator is
bound by slot only. Only the constructor and eight raw bytes of core drop
glue at the error vtable's first entry get new credit.

## Replay

Use the [helper dependencies](../RE-001-node115-foundation-map-helpers)
in two offline release trees. From the root run

```bash
p=research/work-items/RE-001-node115-foundation-stream-open
w=work/foundation-wave20-integrated
for i in c d; do
    bash "$p/build.sh" "$w/wp-$i" "$w/helpers-$i/release/deps"
    python3 -B "$p/verify.py" "$w/wp-$i"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline --features tokio-supervision
```

[Offline results](validation.txt) include the earlier failure and both
rebuilds. The current [TCP vector comparison](../RE-012-node115-report-vectors)
passes for all three writer tables with the raw-value build. That build
still emits a 263-byte opener. Running the archived report-lines check
against live daily writer sources failed at vector unwind. Combining its
old standalone probe with current integrated objects failed at frame
comparison. Preserve those prior inputs for their original scope.

The admission-worker manifest tracks the lock module's two leading
comments converted to ordinary comments for inclusion in the integrated
crate. Its two existing object sets a-15 and admit-b-15 passed the
admission proof again. No new admission build or coverage is claimed.
The Foundation identity gate remains open.
