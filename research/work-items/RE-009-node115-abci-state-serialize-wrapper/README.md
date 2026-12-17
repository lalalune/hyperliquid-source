# RE-009 · State serialize wrapper `0x22ebdc0`

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` (issue #3923). The bounded question was whether independent Rust reproduces the function that the
state save path `0x26a2810` (window `node115-fp-w9-abci-26a2810`) calls at `0x26a28a0` before it writes the state.

| Function | #115 half-open FDE | Bytes | Equal before relocation | Equal outside RELA fields | Fields |
| --- | --- | ---: | ---: | ---: | ---: |
| State serialize wrapper | `0x22ebdc0..0x22ebea4` | 228 | 213 / 228 | 208 / 208 | 5 |

The body is relocation-qualified, not raw-equal. It is registered as one first-party window (228 bytes).
No gate in `research/progress.json` changes.

## Observations (static)

* The function tests the byte at serializer offset `0xb`. When it is set it calls `0x25e7670`, otherwise `0x25e7940`,
  both with length 1. These are the registered rmp 0.8.14 windows `write_map_len` and `write_array_len`.
* A failure of either is returned as `Err` with discriminant word `0x8000000000000000` (the first error variant).
  `0x8000000000000004` is `Ok`. The result is 24 bytes.
* When the flag is set it writes the 8-byte key `exchange` (`0x458fc8`) through `0x25e8750` (`write_str`).
* It loads a pointer from its first argument and calls `0x2c6bee0` with that pointer and the serializer.
  `0x2c6bee0` is not registered and not claimed here.

## Inferences and model

* The shape is what `serde_derive` generates for a struct with one named field, monomorphized for
  `&mut rmp_serde::Serializer` over `&mut Vec<u8>` (rmp-serde 1.3 keeps `is_named` in a runtime config, here at `+0xb`).
  [model.rs](probe/src/model.rs) uses a struct `AbciStateRef` whose only field `exchange` borrows an `Exchange`,
  serialized by `rmp_serde::to_vec_named`. The struct name, the outer type and the writer type are inferences. The
  config offset only shows that the writer is one word. `Exchange` is an opaque stand-in whose serializer is kept out of line.
* Build shape matters. With one codegen unit the wrapper was inlined away and the rmp writers were inlined into it.
  As an rlib the `Exchange` call went through the GOT (one byte longer). A binary crate with 16 codegen units
  reproduces the native call forms. These were development observations; the script does not recheck them.

## Not established

* The native type names and the body of `0x2c6bee0`.
* Unwind tables (the function has no landing pad; its FDE contents are not compared).

## Method and normalization

The script builds the probe binary with rustc 1.95.0 (`opt-level=3`, overflow checks, 16 codegen units, release
default ThinLTO within the crate, `-Csave-temps`) against locked rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.230 and
tikv-jemallocator 0.6.0. The original build flags are unknown. It requires the pinned digest, the real `.text` FDE
extent and one whole `STT_FUNC` section. Only four-byte PC32 and PLT32 displacements at the decoded native operand
offsets (addend -4) are excluded. Each destination is read back from the ELF: the key bytes, the three registered rmp
windows by start and digest, and the FDE digest of `0x2c6bee0`. It rejects an opcode mutation, detects a
displacement mutation by destination readback and finds the call from `0x26a2810`.

## Reproduction

Run from the repository root with the cached locked crates (`cargo fetch` once), Python with Capstone 5.0.7 and rustc 1.95.0.
No captured executable is launched. Output directories are disposable.

```sh
p=research/work-items/RE-009-node115-abci-state-serialize-wrapper
CARGO_NET_OFFLINE=true python3 -B "$p/serialize.py" --out work/abci-ser-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See [offline.log](offline.log). [compiled.json](compiled.json) keeps the comparison, relocation records and
bindings. [bodies.bin](bodies.bin) is the local body.
