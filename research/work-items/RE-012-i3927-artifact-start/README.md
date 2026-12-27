# RE-012 #3927 · Artifact startup at 0x4ec71b0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `43fe7ff529d`. This comparison covers the complete startup FDE
[0x4ec71b0, 0x4ec79f7). It connects the [cache and lock observations](../RE-012-node115-gossip-artifact-snapshot/)
to the [updater build](../RE-012-i3927-node-runtime-dec25-wave1/).

## Startup and dispatch

Both startup callers use the pointer at 0x64e7418. Calls at 0x2aebdc7 and
0x2cb73e7 pass the chain selector. Values 0 and 1 take the empty path
and omit updater dispatch. Values 2 and 3 use the cache key
`node_artifact_2`. The read goes to 0x50db530 and a successful read
reaches 0x50da0e0. Failure takes the warning and download path, using
`node-artifact-2` at 0x9188e2. A successful download reaches the writer
at 0x5942c00. Failure of this fallback leaves the initial value empty.

The lock constructor 0x567c260 precedes the 1,800-byte shared allocation.
The public path reads `initial_index` through 0x4f2baf0 and hands a
24-byte closure to 0x15d63c0. The table at 0x649dc38 has drop address
0x4e52300, alignment 8 and call slot 0x4e4cbb0. This is the previously
matched updater loop. Its body receives no additional credit here.

## Reproduction

[verify.py](verify.py) makes a temporary copy of the earlier MIT Rust
harness, retaining its local dependencies and lock. It arranges source
positions to reproduce three Locations in `node/src/artifact.rs` at
26:29, 30:42 and 77:31 and one in `base/src/data_cache.rs` at 97:9.
The verifier checks both path pointers and text. The observed positions
do not establish the original source layout.

Rust 1.95.0 uses ThinLTO, 16 codegen units and the earlier inline threshold
of 239. LLVM 23.1.5 compiles the optimized IR with traps on unreachable
blocks except after noreturn calls. The [plain body](plain.bin) is the
right size with 72 fixed differences starting at +0x90. In that build the
lazy initialization slow path precedes the large allocation error path.
One synthetic branch weight of 1:1800 replaces 1:2000 on the null check
for the 1,800-byte allocation. This moves its failure block to +0x687,
ahead of lazy initialization at +0x699. The 24-byte allocation retains
its original hint. No operation, control edge or constant changes.
The original compiler profile is unknown.

| Comparison | Equal |
| --- | ---: |
| [Unplaced object](body.bin) | 1,837 / 2,119 bytes |
| Outside 73 four-byte ELF relocation fields | 1,827 / 1,827 bytes |
| [After placement](placed.bin), no mask | 2,119 / 2,119 bytes |
| CIE, CFA, personality, LSDA and call-site rows | equal, 25 sites |

The [50 bindings](bindings.json) describe the observed addresses of
symbols and selected fields. The [records](records.json) keep both
comparisons, including all fixed differences. The build never consumes
target instructions. The verifier checks literal data, Locations, the
closure table, direct and indirect call destinations, memcpy and unwind
imports. Link addresses are observed inputs. Stand-in callees and
other external data, including lazy state, need separate validation.
This comparison establishes neither a complete node build nor the
node-runtime identity gate.

## Evidence

Change types: non-ui

Proof of change: [offline build log](offline.log) and
[corruption tests](../../../tests/test_node_runtime_artifact_start_115.py).
The two clean builds compile only. The node, visor and harness are never
executed. No artifact service is contacted. Run from the repository root.

```sh
python3 -B research/work-items/RE-012-i3927-artifact-start/verify.py
python3 -B tools/run_tests.py --only test_node_runtime_artifact_start_115.py
```
