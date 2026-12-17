# RE-012 — What do the four CLI result readers return or release?

Component `node-runtime`. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Hexadecimal VAs below have exclusive ends. The analysis covers the four
complete functions and five dependency functions in [records.json](records.json).
Only the stated sites in the callers and producers were analyzed.

## Evidence

Change types: non-ui

Proof of change: [cli.rs](../../../src/node-runtime/src/cli.rs) consumes
the two kinds of result. [cli_results.rs](../../../src/node-runtime/tests/cli_results.rs)
checks delayed typed decoding, borrowing, missing and invalid fields, trailing
data, all ASCII suffix bytes, ownership transfer and single cleanup on failure.
The tests use synthetic values. The wallet boundary accepts an already
constructed result. Nothing generates or loads a key, signs, submits or
executes a command. The original node was only read as data.

Test results and runtime logs: [validation.txt](validation.txt) records local
builds, test output and the outstanding full-suite failures. No CI or
container claim. [rebuilt.hex](rebuilt.hex) contains unmodified compiler
bytes in record order. The records retain the captured bytes, both hashes,
raw differences, every relocation and its checked destination, file offsets,
source and native locations, caller slices and error-table witnesses.

## Observations

| Caller | Complete reader | Input and success copy | Panic in node/src/hl_node.rs |
| --- | --- | --- | --- |
| 2ae5159 | 2ac9cb0..2ac9d18 | word e2 fails, copy f0 from +0 | 214:56 |
| 2cdf246 | 2cac9f0..2caca58 | word e2 fails, copy f0 from +0 | 214:56 |
| 2ae5686 | 2ac9c40..2ac9ca9 | word 1 fails, copy 98 from +8 | 322:63 |
| 2cdf77d | 2cac980..2cac9e9 | word 1 fails, copy 98 from +8 | 322:63 |

All four compare a 32-bit word. At 2ae5144 and 2cdf231 the two CLI
dispatchers pass the pointer and length at +228 and +230 to 1d77ef0.
This decoder calls 2bd34f0. If decoding succeeded, the suffix loop checks
bytes through 20 against the mask 100002600. Only 09, 0a, 0d and 20 pass.
A trailing token replaces the result with e2, stores the error at +8 and
drops the decoded value. Both callers copy the returned f0 bytes again.
The other producer, through 64e1380, stores success at 1588635 or sets
the error pointer and tag at 1588651..158865c. Its payload stays opaque.

Each success tail transfers to the dynamic memcpy slot 64df508. On failure,
+8 supplies the error object passed by reference with the exact message,
Debug table and Location to 1680c30. Unwind releases the error, resumes
the exception and has a second-panic edge to 1680cab. For the action, the
table destructor and unwind call agree. Both JSON destructors release the
tag-zero allocation when its length is nonzero, route tag one to the I/O
destructor and release the 40-byte box even on unwind. The wallet
landing pads call the first entry of the object's own table. The out-of-line
table destructors tail-call that same entry. The formatter at 1457040
dereferences once and jumps via 64dfc18 to 14566a0.

## Inference and implementation

The target Debug callees agree with the [prior dependency census](../RE-002-node115-thinlto-std-vendor-census/census.json)
for serde_json at 5c549d0 and anyhow at 14566a0. The earlier JSON match
used 1.0.120. This build uses the runtime's locked 1.0.154 and anyhow
1.0.86. The comparisons do not uniquely identify the original versions.
[probe.rs](probe.rs) instantiates the real runtime functions using the
[dispatch enum](../../../src/action-dispatch/src/dispatch.rs) and the
[tag crosswalk](../../../src/action-wire/src/variants.rs). Its opaque
134-tag VoteGlobal carrier uses a 32-bit discriminant to test the observed
read width. The 152-byte wallet carrier has no field semantics. The tests
exercise the generic JSON parser with a small fixture. The full action
schema, wallet construction, scheduling and command side effects remain open.

Two independent Rust 1.95.0 ThinLTO builds give the same objects. Four
runtime windows total 418 bytes, of which 298 agree raw. Five dependency
windows total 231 bytes, of which 187 agree raw. Two 8-byte destructor
bodies agree in full. The verifier masks only four-byte PC32, PLT32 and
GOTPCREL fields from each relocatable FUNC with addend -4. It flips one bit
in each of the 649 target bytes. All 485 unmasked changes break the byte
match and all 164 masked changes break a destination check. The two
source locations differ from the original file and line values.

[negative.json](negative.json) preserves two failed comparisons to the
103-byte JSON destructor. The system allocator emitted 176 bytes. Jemalloc
with the I/O destructor inlined emitted 229. Giving an independent
std::io::Error its own Debug table in the probe keeps the I/O call out of
line, as in both target copies. Its local body is 173 bytes versus 209
for each target. The [earlier comparison](../RE-001-node115-wave20-unattributed-a-census/)
for those two callees is independent. This build still differs there.
No claim covers the whole exception table, allocator, nested Debug code,
data identity or linked ELF. No milestone change is requested.

## Reproduce

From the repository root, with the locked allocator sources cached locally,
use separate fresh output paths. The runtime builds with an empty Cargo
home. DEPS_DIR may point to an existing release build of the same locked
allocator. The recorded run tested both modes.

```bash
p=research/work-items/RE-012-node115-cli-result-boundaries
d=work/runtime-gossip-115
for n in 45 46; do CARGO_BUILD_JOBS=3 bash "$p/build.sh" "$d/build$n"; done
python3 -B "$p/verify.py" "$d"/build{45,46}
RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)" cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The next question is whether the analogous named MessagePack stream
serializer at 4e09ab0 retains its error and allocation paths under ThinLTO.
