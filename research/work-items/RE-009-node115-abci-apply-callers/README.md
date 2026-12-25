# RE-009 #3923 · Three application callers and their unwind paths

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Build base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. The imported Rust
source and comparison tools are unchanged at
`3826a149948af5be0eae5a58c514b2c1ebfb7802`. All addresses are ELF virtual
addresses. Only independently authored Rust tests ran. The captured node
was read offline.

## Result

One [Rust wrapper](caller.rs) reproduces three whole 224-byte `.text`
functions after relocation checks. [wrapper.bin](wrapper.bin) is the
unmodified rustc ET_REL function. [records.json](records.json) retains
the source references, raw mismatch offsets, target bindings, unwind
records and hashes. The [registry shard](../../byte-windows/abci-apply-callers.json)
uses that same source extent three times with distinct target references.

| FDE and exclusive end | Dispatch site | Application | Input destructor | Raw equal | Equal outside fields |
| --- | --- | --- | --- | ---: | ---: |
| `0x2774590..0x2774670` | `0x27745e0` | `0x2d23610` | `0x2778aa0` | 172/224 | 169/169 |
| `0x56185e0..0x56186c0` | `0x5618630` | `0x5a04e40` | `0x5624c10` | 180/224 | 169/169 |
| `0x56186c0..0x56187a0` | `0x5618710` | `0x5a06600` | `0x5624c10` | 180/224 | 169/169 |

The 672 bytes belong to the ABCI dispatch wrappers. Shared Rust runtime
functions and previously registered data receive no additional credit.
The original [flag accessor packet](../RE-002-node115-abci-apply-flag-key/README.md)
identified the six cleanup calls into `0x150bff0`. This comparison includes
those call sites, both conditions, the payload move, dispatch and every
exceptional instruction.

## Behavior and bindings

Each wrapper takes return storage in RDI and a job in RSI. It replaces a
one-byte TLS flag at TP minus `0x638` with 1. A previously set flag triggers
a temporary clear, a force of the cached argument summary and a second
set. The cache value is unused here. The wrapper moves the first 32 bytes
of the job into stack storage and passes the engine pointer from `+0x20`
and the payload to the application. The guard clears the flag to zero on
both normal return and application unwind, including nested calls.

The Rust probe preserves the 24-byte action stride, owning vector, extra
word, mutable engine reference and 256-byte result convention. The
`execute` callback and `Action::drop` stand in for delegated operations.
Their Rust signatures are layout witnesses. No field names or Rust types
are recovered from symbols. The cache uses the existing independent
[build-mode reconstruction](../../../src/node115-base/src/build_mode.rs).

[compare.py](compare.py) checks each of thirteen object relocations per
body. Twelve are four-byte PC32, PLT32 or GOTPCREL fields. One GOTTPOFF
field uses the checked initial-exec to local-exec conversion of the
preceding three bytes. The register-preserving rewrite and the signed
TLS displacement are checked separately. No stack displacement, branch
or additional instruction is masked.

* The reset thunk at `0x150bff0` also matches outside its checked TLS
  relocation. Both reset references bind to the same thunk, and its
  relocation names the same one-byte cell as the entry access.
* The 32-byte cache at `0x64f01c0`, the 40-byte callback table at
  `0x63fe250` and the Once location at `0x63fe278` match the compiler's
  data sections. The two 78-byte table callbacks at `0x1568980` and
  `0x155fd80` match outside their relocation fields, with equal unwind
  records. The location pointers resolve to `library/std/src/sync/once.rs`
  at line 219, columns 20 and 49. The path comparison uses rustc's full
  commit and a remapped standard-library source prefix.
* Once dispatch uses `0x64df9f0 → 0x5c87d50`. The double-unwind path
  uses `0x64df4c0 → 0x1680cab`. The final resume call reaches
  `0x63f0a50` and the `_Unwind_Resume` jump slot at `0x64ee178`.

## Unwinding and tests

All three full FDE ranges, CIE programs, CFA programs, LSDA contents and
personality references compare equal using the repository unwind reader.
The reader resolves link-time CIE, LSDA and personality references by
content or name. No excess CFA padding is trimmed. The call-site table
is identical across the rebuild and the three callers.

| Relative range | Landing | Meaning |
| --- | --- | --- |
| `+0x48..+0x55` | `+0xc8` | clear the flag after application unwind |
| `+0x88..+0xad` | `+0xb5` | release the unconsumed input if the cache force unwinds |
| `+0xb8..+0xc0` | `+0xc2` | abort on a second exception during input cleanup |
| `+0xc0..+0xe0` | none | remaining cleanup and resume |

Two clean builds agree on the raw wrapper bytes and complete extracted
records. A one-bit change at each of 224 target code positions per body
fails a code, relaxation or destination check. A one-bit change at each
of 105 compared CIE, CFA and LSDA byte positions per body also fails.
The [Rust tests](cases.rs) cover normal, nested and unwinding calls,
including result transport, guard clearing and exactly one input release.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12 and rustc
1.95.0 (LLVM 22.1.2) and a linker for the probe cdylib, run

```sh
P=research/work-items/RE-009-node115-abci-apply-callers
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/compare.py"
```

The [offline log](offline.log) records the compiler and input hashes,
comparison and test output. Builds use 16 codegen units, ThinLTO, PIC,
optimization level 3, checked integer overflow and saved temporary
objects. `RUSTC_BOOTSTRAP=caller` enables only the crate-scoped
`-Ztls-model=initial-exec` invocation. `--write` regenerates the raw
wrapper, comparison records and shard. Build directories under `work/`
are temporary. No Cargo dependencies are added.

## Limits

The reconstructed argument initializer at `0x1568de0` still emits 2,598
bytes against 2,364 native bytes. The dispatcher verifies the pointer and
initial storage, while the initializer remains open. No identity claim
is made for the delegated application, input drops, Once runtime,
allocation, full linked image or other callers. No milestone change is
requested. The next question is whether matching caller and application
code can be emitted in one native Rust build.
