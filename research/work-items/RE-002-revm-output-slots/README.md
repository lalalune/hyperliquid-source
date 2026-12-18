# RE-002 #11388 #3929 · REVM output layout across the 23 registry entries

Foundation / vendored-crates. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ef9306fec7 plus the RE-002 reader comparator and MSM probe locks.
All addresses are ELF virtual addresses. Static comparison only.

## Question and result

Does the missing refill field seen at [identity](../RE-002-node115-revm-output-layout/README.md)
also distinguish the other 22 entries? Yes. With the same Linux dependencies,
revm-precompile 36.0.1 reproduces every complete wrapper outside its object
relocations. Release 36.0.0 writes an extra zero qword at output offset 0x58
in every wrapper. It misses all 23 extents. The 36.0.3 build duplicates the
36.0.1 wrapper bytes, including the zero relocation placeholders, CFI and
exception table lengths. The wrappers constrain the private fork's layout.
They leave the upstream revision ambiguous.

## Evidence

The [registry replay](../RE-002-node115-revm-precompiles-link/README.md)
identified the run at 0x64c04c8. [outputs.py](outputs.py) selects the 23
56-byte read-only descriptor sections referenced by the rebuilt
`init_precompiles`, in object order. Each descriptor matches the ELF bytes
including its empty pointer field. The single R_X86_64_64 relocation at +24
names a definition in the same build. The corresponding dynamic RELATIVE
entry in #115 chooses the FDE for that comparison. This also separates
otherwise identical templates. The 23 distinct targets have 11 distinct
unlinked body hashes. No new windows or twin credit.

| Descriptor | Target | 36.0.1 and target length | 36.0.0 length | Reservoir store offset in target | Extra store offset in 36.0.0 |
|---|---|---:|---:|---:|---:|
| 0x64c0500 | 0x5c3b270 SHA256 | 292 | 300 | 237 | 241 |
| 0x64c0570 | 0x5c3b440 identity | 237 | 249 | 201 | 209 |
| 0x64c07a0 | 0x5c3ae10 KZG | 410 | 418 | 341 | 345 |
| 0x64c0810 | 0x5c100b0 G1 MSM | 146 | 154 | 131 | 135 |
| 0x64c0880 | 0x5c10b80 G2 MSM | 146 | 154 | 131 | 135 |
| 0x64c0998 | 0x5c1ede0 P256 Osaka | 359 | 367 | 276 | 280 |

[Offline results](offline.log) include all 23 pairs. [Records](records.json)
retain instructions and offsets, FDEs, object hashes, CFI, every relocation
and its target for matched bodies. [Outputs](outputs.bin) and
[control](control.bin) concatenate complete unlinked sections in descriptor
order. Positive and negative locks differ only in the revm-precompile version
and checksum. The 36.0.3 lock additionally uses android_system_properties
0.1.6 instead of 0.1.7 outside this target.

## Implementation and comparison

[The Rust probe](probe.rs) retains the public crypto provider and Osaka
registry. [Build](build.sh) uses the [MSM probe](../RE-002-revm-msm-zeroize/README.md)
locks with the local package renamed. It compiles two final ThinLTO passes
per configuration, reusing Cargo dependencies and refreshing the root input.
The comparator checks both passes, including the controls.

* 23 wrappers, 3,922/4,132 raw bytes. All 3,856 fixed bytes match.
  Only the 69 four-byte PC32, PLT32 and GOTPCREL fields are masked. Nothing
  is filled. Removing the first field, shifting by one byte or flipping the
  first bit rejects each positive comparison. CFI matches apart from trailing
  zero padding. No wrapper has an LSDA.
* 17 distinct helpers reached through the object symbols, with 15,259/15,996
  raw bytes, all 15,044 fixed bytes, 238 fields and 216 LSDA bytes checked.
  These include the G1 and G2 routines at 0x5c10150 and 0x5c10c20. The two
  schedules for each BN254 operation share one run target. Repeated calls
  to 0x5bee2d3 also count once.
* The five static Bytes tables at 0x64c0190, 0x64c0268, 0x64c0420,
  0x64c0a18 and 0x64c0cf0 have five bindings each. Their local clone
  routines refer back to the selected table at field +22. Local drop and
  uniqueness stubs are raw equal. The two shared slots point to 0x161be20
  and 0x161bd80. Their bodies remain unchecked here. The 64-byte KZG
  result at 0x943deb agrees with the compiler constant.
* [Changing only revm-precompile to 15 codegen units](split.bin) in
  36.0.1 leaves 22 wrapper matches. KZG at 0x5c3ae10 becomes a 146-byte
  wrapper with a separate run call. The same setting reproduces both
  provider MSM bodies in the earlier experiment. No combined build claim.

## Reproduce

Use Linux x86-64, rustc and Cargo 1.95.0, GNU find, sed, Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. Run at repository root with a cached
registry and fresh output directories. Start with the MSM build if its
work/i16v1, i16v0 and i16zero manifests and locks are absent.

```sh
bash research/work-items/RE-002-revm-msm-zeroize/build.sh
p=research/work-items/RE-002-revm-output-slots
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, elftools, capstone; print(sys.version.split()[0], elftools.__version__, capstone.__version__)'
sha256sum -c "$p/locks.sha256"
python3 "$p/outputs.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Regenerate the three binaries and records with `outputs.py --write`.
Neither probes nor captured binaries were executed. No component gate changes.
The initializer at 0x5c18c60 itself has 5,181 bytes against 5,586 here.
External allocator and import bodies, indirect provider dispatch, recursive
helper closure, CIEs, linked placement and exact fork identity remain open.
Next test the initializer and all 23 wrappers together using the registry
replay's alloy-primitives features.
