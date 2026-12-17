# RE-001 | What setting feeds the restart counter comparison?

Foundation for Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` with integrated
local changes. [RE-015](../RE-015-node115-restart-threshold-source/README.md)
modeled the counter and clamp using a supplied parser result. This packet
implements the setting read and verifies the shared wrapper. No captured
executable or user configuration was used.

## Target evidence

Both `0x2af011a` and `0x2cbb6b4` call through `0x64e1200` to the
213-byte FDE at `0x1562300`. Each compares the counter with the result
using an unsigned below branch. The wrapper forces the static config cell
at `0x64f06c0` through `0x64e0918`. It formats the String at +24 with the
41-byte suffix at `0x4315ec`, calls `0x1501b80` with the location
`base/src/u.rs:595:5`, frees the path and raises a zero result to one.
The setting itself is read on each invocation.

The [reader](../../../src/node115-base/src/restart.rs) follows the fixed
`/hyperliquid_data/n_restarts_to_page.json` consumer. The helper at
`0x1500c10` expands only an initial `~/` using the home field at +0,
a slash and the remaining text. It preserves repeated separators. At
`0x1501bb0` the reader calls the [regular file predicate](../RE-009-node115-checkpoint-home-selection/README.md)
through `0x64e0950`. Its metadata calls at `0x1500d3d` and `0x1500db2`
share the slot at `0x64e0930`. A failed first probe returns false. A second
failure checks the argument cache at `0x64f01c0` before returning false.
Success tests the mode against `0x8000` under mask `0xf000`. The reader's alternate extension
branch compares against `rmp`. This fixed path takes the text read at
`0x1501d0e` and the visitor at `0x1574a60`. The latter checks integer
type and sign, admits only space, CR, LF and tab around the value and
rejects trailing input. File and decode errors converge on dropping the
error and returning zero at `0x1501d53`. The reconstruction implements
the resulting unsigned count for this JSON path. The integrated
[file reader](../RE-001-node115-foundation-file-read/README.md) supplies
the missing-file diagnostic, extension selection and I/O errors. This
consumer cannot select the binary branch. Parser error allocation and
MessagePack decoding are outside this packet.

## Offline comparison

The [comparison crate](lib.rs) compiles the current Foundation module
and the [runtime entry](../../../src/node-runtime/src/restart/threshold.rs)
together with the reconstructed global-constants crate. A separate-crate
trial produced a six-byte GOT call to the reader and 214 bytes overall.
The same-module build gives the target's five-byte direct call. Each
independent build has 165 of 213 equal raw bytes and all 165 unmasked
bytes equal. The [records](records.json) and [rebuilt bytes](rebuilt.hex)
also cover five new sysroot bodies totaling 428 bytes and two existing
formatters. The [verifier](verify.py) checks complete FUNC/FDE extents,
the two Once tables, the 88-byte initial cell and initializer reference,
source locations, formatting data and call sites. Only four-byte relocation
fields are masked. Controls change 25 sites, eight opcodes and 27
displacements separately.

Expansion has equal extent but the pointer increment and length decrement
are reversed. The four unmasked differences at offsets 111, 112, 115 and
116 remain in the negative record. The original single-probe reader measured
1,004 versus 950 bytes. The shared predicate reduced it to 937 bytes. Including
the shared document reader with extension dispatch and error allocation
produces 1,270 bytes against 950. The verifier checks the call to that predicate and its two
metadata relocations at offsets 29 and 60. This build produces 221 bytes
for the predicate versus 291 in #115. The separate RE-009 match receives
no additional credit. Synthetic tests exercise a symlink before creation
and after removal of its target as well as a successful read through it.
The config initializer, underlying parser, outer restart
loops and full Foundation identity remain uncredited here.

[Validation](validation.txt) includes fresh Rust 1.95.0 builds and tests.
The [smoke test](smoke.sh) runs only the newly compiled Rust under a
temporary HOME. It checks the actual shared config lookup and eight reads
across file creation, edits and deletion. New code is MIT. Dependencies
retain their licenses.

```sh
p=research/work-items/RE-001-node115-foundation-restart
for rep in a b; do
    w=work/restart-setting-$rep
    CARGO_TARGET_DIR="$PWD/$w/deps" cargo +1.95.0 build --offline --locked --release -j2 \
        --manifest-path research/work-items/RE-001-node115-foundation-map-helpers/Cargo.toml
    bash "$p/build.sh" "$w/build" "$w/deps/release/deps"
    python3 -B "$p/verify.py" "$w/build"
    bash "$p/smoke.sh" "$w/build" "$w/deps/release/deps"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```
