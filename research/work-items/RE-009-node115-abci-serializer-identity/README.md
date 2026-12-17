# RE-009 · Live checkpoint serializer at state.rs:151

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static ELF analysis only. One first-party caller in the original [diagnostic set](../RE-009-node115-abci-checkpoint-execution/ranges.tsv).

## Named MessagePack control

The complete FDE at `0x26a2c80..0x26a326e` is 1,518 bytes and decodes to 316 instructions. [The independent Rust caller](serializer.rs) reproduces it with `rmp_serde::to_vec_named` and `serde_json::to_vec_pretty`. Both serializer bodies remain external to this comparison. The two branches use the same single-reference wrapper. The output path is a separate borrowed slice. A previous model placing that slice inside the wrapper got the extent right and the stack layout wrong.

| Rebuild | Raw equal | Equal outside the 52 four-byte fields | Unmasked mismatch |
|---|---:|---:|---|
| [Named](bodies.bin) | 1,315 / 1,518 | 1,310 / 1,310 | None |
| [Compact control](compact.bin) | 1,314 / 1,518 | 1,309 / 1,310 | `0x26a2ddf` |

The control recompiles the same source with `to_vec`. All 52 relocation descriptions and the full function length stay equal. Byte 351 of the body is 1 in the captured ELF and named build, 0 in the compact build. It belongs to the immediate at `0x26a2dd8` configuring the serializer. This distinguishes a named map from a positional tuple in this caller.

## Observations and boundaries

* The caller reads height at +0x28, skips the exact nine-byte spelling `/dev/null` and tests the last path extension with ASCII case folding against `rmp`. The path branch implements the [existing classifier](../../../src/node115-abci/src/state.rs). The JSON path requests 128 bytes and uses two spaces of indentation.
* The named and pretty calls go to `0x22ebdc0` and `0x22ebc70`. Each references the eight bytes `exchange` at `0x458fc8`. The target takes the exchange reference from the first word of the wrapper. The inner exchange codec is not established here. The stand-in deliberately returns an error to prevent emitting an incomplete checkpoint.
* Both serialization errors go through different functions referencing the same `savep` format at `0x44e417`. On success the caller invokes `0x15020f0` before `0x15024a0` at `state.rs:151:17`. Failure leads to the unwrap at `state.rs:151:35`. The two helper implementations and filesystem effects remain open.
* Exact null output skips encoding and writing. It still reaches timing and the `serialized abci state` report. The time conversion divides nanoseconds by one billion, adds whole seconds and handles positive infinity as zero. The code uses `Instant` and a finite-value check for this nonnegative measurement.
* The proof covers only the caller. It does not recover a production state type, original dependency lock, logger, vtable implementations or whole ELF. The local manifest pins real probe dependencies. Names, representation and build settings in this reconstruction remain hypotheses outside the measured machine code.

## Offline verification

```sh
p=research/work-items/RE-009-node115-abci-serializer-identity
python3 -B "$p/rebuild.py" --out work/abci-serializer-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rust 1.95.0, ThinLTO, eight codegen units and import limit 110 for the caller. The bridge uses a separate rlib. The verifier reads whole compiler STT_FUNC sections, authenticates the native FDE and compares only after checking equal extent. [Raw offsets and bindings](compiled.json) record each PC32, PLT32 or GOTPCREL field from the compiler, external operand destinations, helper digests, numeric constants, literals, tables and call locations. The verifier rejects an opcode mutation and detects a changed operand destination independently of normalization. [Offline log](offline.log) includes the negative build and checks. No captured executable ran.

At registration the diagnostic subset had 25 of 41 complete relocation-qualified bodies, covering 18,012 bytes. The remaining 16 total 71,218 bytes. The ABCI milestone remains open.
