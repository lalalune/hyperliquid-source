# RE-002 #3929. Match the six Timer calls in a single Hyper build

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation dependencies rust-core, rust-alloc and vendored-crates.

The [paired Hyper probes](../RE-002-node115-hashbrown-hyper-resolver-tcp/)
emitted the parent, TCP child and both Arc cleanups together. Their
Timer cleanup measured 210 bytes against the three 136-byte target
functions. Can the same build reproduce all of those forms?

## Controlled change

The [Tokio runtime probe](../RE-002-node115-tokio-runtime-drops-link/probe/Cargo.lock)
uses signal-hook-registry 1.4.2. Select that version in the paired
Hyper build. The only changes to the P01 lock are the version
(1.4.8 to 1.4.2), checksum and removal of the errno dependency
from this package. Keep Hyper 0.14.16 with the same late URL patch,
Tokio 1.53.1, h2 0.3.26 and the existing release profiles. Keep the
[older control results](../RE-002-node115-hashbrown-hyper-resolver-tcp/controls.json)
for comparison. A change to a dependency may affect compiler symbol
identities and inlining elsewhere. This experiment cannot identify the
node's signal-hook-registry version uniquely.

## Static observations

Both probes reproduce the same three parent and three TCP bodies as
the baseline. Those six FDEs match 2,027/2,370 bytes directly and
1,938/1,938 outside the compiler's 108 four-byte relocation fields.
All 81 immediate Rust call or jump references now lead to a function
that matches the corresponding compiler section outside its own
fields. The other 27 references are the same 18 allocator slots, six
unwind calls and three jump tables. Only the six Timer comparisons
change in the [edge records](records.json).

| TCP child | Timer called at +216 and +436 | Timer raw | Scheduler Handle called at Timer +102 |
| --- | --- | ---: | --- |
| 0x15a8900 | 0x15acd10 | 112/136 | 0x15ac360 |
| 0x174ccc0 | 0x174edb0 | 112/136 | 0x174e7b0 |
| 0x2a938c0 | 0x2abc7e0 | 112/136 | 0x2ab7550 |

In each Timer the six offsets below are compiler relocations. Each
field is four bytes with addend -4. Read the signed native PC-relative
displacement and resolve indirect references through the ELF relative
relocations. Every listed function matches outside its compiler fields.

| Offset | Destination | Direct bytes |
| ---: | --- | ---: |
| +14 | TimerEntry drop via 0x64dfe40 to 0x5ceafd0 | 433/468 |
| +38 | Arc drop via 0x64dfdc8 to 0x5ce8da0 | 709/801 |
| +55 | Arc drop via 0x64dfdb8 to 0x5ce86d0 | 337/389 |
| +102 | local scheduler Handle drop | 35/43 each |
| +126 | _Unwind_Resume PLT at 0x63f0a50 | binding only |
| +132 | panic_in_cleanup via 0x64df4c0 to 0x1680cab | 12/20 |

The Arc destinations and compiler symbols agree with the TCP child's
references at +75 and +204. Both probes reject every individual
non-relocation byte flip and every field omission for the three
Timers, parents and TCP children. They also reject a bit flip at each
of the 84 jump-table bytes. [Saved compiler sections](bodies.bin)
contain one Timer, one TimerEntry and one Handle in that order, with
their original unplaced fields. Each probe independently gives those
647 bytes. The checks leave final placement, deeper callees, allocator
implementation and whole-ELF identity open. Existing window ownership
and progress remain unchanged.

## Offline replay

Use the [paired build prerequisites](../RE-002-node115-hashbrown-hyper-resolver-tcp/#offline-replay)
with signal-hook-registry 1.4.2 also in the local Cargo cache. Rust
1.95.0 uses ThinLTO, overflow checks and 12 codegen units for the P01
probe, then 16 units for the connector probe. The P01 source and
original lock, both patches and both crate archives are pinned by the
paired preparation step. The checker verifies the changed lock and
the baseline report, then compares the saved objects to #115. No
captured or output executables run.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-hyper-resolver-tcp
here=research/work-items/RE-002-node115-hashbrown-hyper-signal
(cd "$here" && sha256sum -c MANIFEST.sha256)
mkdir -p work
dir=$(mktemp -d "$PWD/work/hyper-signal.XXXXXXXX")/candidate
archive=$(find "${CARGO_HOME:-$HOME/.cargo}/registry/cache" -name hyper-0.14.16.crate -print -quit)
python3 -B "$p/rebuild.py" "$dir" --prepare "$(dirname "$archive")"
h="$dir/harness/Cargo.toml"
cargo +1.95.0 update --offline --manifest-path "$h" -p signal-hook-registry --precise 1.4.2
CARGO_TARGET_DIR="$dir/target" RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --manifest-path "$h" --locked --offline --release
python3 -B "$here/rebuild.py" "$dir"
```

The [offline log](offline.log) records both the initial comparison
with reused build dependencies and a fresh target directory replay.
