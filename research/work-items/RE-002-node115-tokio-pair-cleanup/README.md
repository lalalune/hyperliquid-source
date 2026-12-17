# RE-002 #3929 · Five two-field cleanup layouts

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only. Neither the captured node nor the probe was run.

## Question and evidence

The [same-extent census](../RE-002-i3929-harness-same-extent-census/) assigned 28 functions the compiler section for `http::request::Request<hyper::Body>` from http 0.2.12. Nine comparisons still agree outside relocations with the 224-byte split. The other 19 disagree in both adjustments of the pointer for the second drop. Does rustc reproduce their full cleanup sections when the two field sizes are constrained independently?

[The Rust probe](pair115.rs) takes pointers to ordinary `drop_in_place` functions for a pair of independently droppable fields. Each field holds an opaque callback and word storage. Field contents and concrete payload types remain unknown. No node bytes or addresses enter the build. Compiler and linker outputs are read separately. All object sections are complete and unmodified.

| Node FDE start | Disjoint caller | First / second field bytes | Prior / new raw bytes of 66 |
| --- | --- | --- | --- |
| 0x22fea60 | 0x23021d0 | 176 / 128 | 49 / 51 |
| 0x2305270 | 0x2306530 | 240 / 64 | 46 / 48 |
| 0x230c050 | 0x2dff7b0 | 376 / 56 | 44 / 48 |
| 0x2c83890 | 0x2cc1120 | 160 / 152 | 47 / 49 |
| 0x38fd270 | 0x38b4bf0 | 512 / 1296 | 42 / 46 |

* Each of the first three callers independently matches a [Vec of pairs](../RE-001-node115-foundation-pair-vec-drop-variants/) compiler section outside its own relocations. Its normal and unwind paths reach the same A, B and B destinations as the element cleanup. The stride and split agree. That earlier probe also emitted the same element bytes with different destructors.
* The fourth caller constructs adjacent values at stack offsets 0x1440 and 0x14e0 using two eight-byte headers and copies of 0x98 and 0x90 bytes. Its unwind path passes the first address to the pair cleanup. It also reaches each field cleanup separately. Those other call sites use separate temporary storage.
* The [slot constructor](../RE-007-node115-dex-registry-slot-lifecycle/) copies 0x200 and 0x510 bytes to adjacent addresses, allocates 0x710 bytes and passes the same temporary to the cleanup on unwind. This proves the split independently. The constructor does not attest the individual callee identities.

## Result and limits

Five active candidates compare 242/330 raw bytes, up from 228. All 230 bytes outside relocation fields agree. None of the five is a complete raw match. All 25 fields remain unresolved. The object provides four PLT32 fields at +8, +30, +48 and +56 and a GOTPCREL field at +62, all four bytes wide. Observed target operands are cross-checks only. They never replace any candidate bytes.

One source section is proposed per independently witnessed layout. Fourteen more sites have distinct callee vectors. They are withheld from registration even though the same literal bytes agree. [Records](records.json) preserve the prior symbol and mismatches, alternate splits, disjoint evidence, observed destinations and separate controls. No HTTP or Hyper payload attribution is established. Existing component and dependency groupings are retained for continuity. Only compiler-generated cleanup structure is claimed. The pointer types, helper implementations, final link and whole ELF remain open.

## Replay

From repository root with rustc 1.95.0, Python 3, pyelftools 0.33, Capstone 5.0.7 and GNU readelf, use two fresh output paths. No network or Cargo downloads are needed with the toolchain already installed.

```sh
p=research/work-items/RE-002-node115-tokio-pair-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
for build in a b
do
    python3 -B "$p/compare.py" --build --target-dir "work/pair115-$build"
done
```

The two original clean builds also passed `--strict-local` and produced identical [logs](offline.log). That option additionally requires the retained [local object and linker metadata](local.json) to replay byte for byte. By default each build is validated against its own linked symbols and the deterministic section and comparison files must reproduce. Omitting `--build` rechecks an existing output.

The 63-byte receiver-free variant fails the extent check. Per mismatch, the script rejects all six other split points, all 46 single-byte perturbations outside relocations and every single omitted field. It rechecks the nine previously qualified 224-byte controls and leaves them unchanged.
