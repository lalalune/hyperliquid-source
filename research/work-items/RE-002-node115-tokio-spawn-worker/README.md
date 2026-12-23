# RE-002 #11389. Tokio spawn for the traced measured worker

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates, Tokio 1.53.1.

The [worker survey](../RE-001-node115-foundation-worker/) follows the launch
of the instrumented worker through 0x15c9d40. The
[earlier Tokio task probe](../RE-002-i11389-tokio-spawn-async/)
left this 872-byte function unidentified. Does the project worker
implementation reproduce the actual generic spawn section?

## Static observations

The [worker driver](../RE-001-node115-foundation-worker/driver.rs)
compiles the [worker](../../../src/node115-base/src/worker.rs) with
the published Tokio library. Rust 1.95.0 emits
`tokio::task::spawn::spawn` for a measured task containing a tracing
instrument. Its cleanup references name `worker::Measured`, Tokio's
`spawn_inner` and `tracing::instrument::Instrumented`. The launch
chain checks the direct call at 0x15c9fa1 to 0x1601430, the vtable
reference at 0x16014c1 to 0x6402d20, the first slot's poll thunk at
0x15e3540 and the path through 0x147cf10 and 0x15fe660 to 0x14fc040.

The two unmodified compiler sections produced with 16 and 12 codegen
units are identical. The [saved section](bodies.bin) matches 763 of
872 bytes directly. All 761 literal bytes match. The 111 excluded bytes
are 27 four-byte compiler fields and a three-byte GOTTPOFF TLS
instruction rewrite. Both registers and the native thread displacement
-0x1130 are checked. The [comparison](records.json) contains the raw
differences and all 27 decoded references in each build.

## Helper differences

In both builds, nine worker references outside the two scheduler calls
lead to matching compiler bodies after their own fields are excluded.
These include two calls to the instrument drop at 0x15bc3f0, four
references through 0x64dfe10 to the Arc release at 0x15c33c0,
the TLS destructor and both 94-byte cleanups. Each build qualifies
one additional scheduler reference. The table shows direct matches
for helpers with the right extent.

| Caller field | #115 destination | 16 units | 12 units |
| --- | --- | --- | --- |
| +610 | 0x1601430 multi-thread bind | 299 vs 665 bytes | 613/665 direct |
| +632 | 0x15e6140 current-thread spawn | 249/279 direct | 269 vs 279 bytes |

The other fields are checked for shared addresses, import bindings,
TLS and source locations. Individual corruptions of all 761 literal
bytes and three TLS instruction bytes fail, as does removing any
one of the 27 fields. These comparisons establish neither a single
matching scheduler build nor final placement, exception data or
whole-library identity.

## Related checks

Applying the separate `early-cse` and `gvn` pipelines from the
[seven-case probe](../RE-002-node115-tokio-spawn-cse/) to the 16-unit
worker codegen module leaves its 872-byte section unchanged. Both
pipelines also reproduce the exact previously reported compiler
sections for the two sampler addresses 0x15ca0b0 and 0x15caed0, traced
monitor 0x15ca2d0 and watcher 0x15ca570. The two sampler copies have
the same compiler bytes. Their individual assignments follow the
worker survey's distinct vtables. These checks add no windows beyond
the single new 872-byte FDE. The 80-byte plain monitor and its differing
destructor are discussed in the
[layout probe](../RE-002-node115-tokio-spawn-monitor/).

## Offline replay

Follow the [P01 preparation and release build](../RE-002-node115-tokio-spawn-cse/#offline-replay)
through the Cargo step. Keep the original 1.4.8 signal-hook-registry
lock. Use Linux x86-64, Rust 1.95.0, LLVM 23.1.5, Python 3.14,
pyelftools 0.33 and the worker driver's cached locked dependencies.

```sh
set -eu
here=research/work-items/RE-002-node115-tokio-spawn-worker
(cd "$here" && sha256sum -c MANIFEST.sha256)
python3 -B "$here/rebuild.py" "$dir"
```

The [checker](rebuild.py) pins the worker sources and driver, builds
the locked worker dependencies offline, uses the same P01 dependency
directory for Tokio and jemalloc, then runs the existing worker build
script with 16 and 12 units. The latter changes only the script's
codegen-unit argument in memory. Both builds use opt-level 3, overflow
checks and ThinLTO. The [log](offline.log) records fresh builds in two
directories. No captured or probe executable runs.
