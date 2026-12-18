# RE-002 #11388 #11387 #3929 · REVM initializer and dispatch in one build

Foundation / vendored-crates. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e0247d89ff including 11f21f06c3. Can the public provider and
all precompile entry points agree with the same initializer in one link?
All addresses are ELF virtual addresses, with ends excluded.

## Observations

[The earlier comparison](../RE-002-revm-output-slots/README.md) needed a
different codegen partition from the [MSM build](../RE-002-revm-msm-zeroize/README.md).
The initializer there had 5,586 bytes. This probe uses the same Rust caller
and revm-precompile 36.0.1 with std, blst, secp256k1 and portable. It enables
alloy-primitives 1.6.1 defaults in the [locked graph](positive.lock).
Only revm-precompile has a codegen unit override of 15. The compiler
emits all 42 complete functions below together.

| Group | Functions | Raw equal | Fixed equal | Four-byte fields | LSDA bytes |
|---|---:|---:|---:|---:|---:|
| init_precompiles 0x5c18c60..0x5c1a09d | 1 | 4,800/5,181 | 4,689/4,689 | 123 | 108 |
| Wrappers from 0x64c04c8 | 23 | 3,922/4,132 | 3,856/3,856 | 69 | 0 |
| Provider from 0x64bff60 | 18 | 21,737/22,554 | 21,482/21,482 | 268 | 352 |
| Total | 42 | 30,459/31,867 | 30,027/30,027 | 460 | 460 |

[Records](records.json) retain the FDEs, complete unlinked STT_FUNC
hashes and offsets in [joint.bin](joint.bin), object relocations and
corresponding node destinations. All 42 qualify only after masking actual
PC32, PLT32 and GOTPCREL fields. No displacement was filled. CFI agrees
excluding trailing zero padding and each object LSDA agrees at the node
pointer for the object length. Each comparison rejects a one-byte shift,
a low-bit mutation and dropping its first field.

The initializer references all 23 distinct 56-byte descriptors, including
the first at field +42. Each method pointer at +24 agrees by table order,
RELATIVE slot and object relocation. The three calls at fields +293,
+565 and +838 go to 0x5c184e0. The next two at +868 and +898 use
0x5c17bd0. Fields +1949 and +3735 select two 19-entry switches at
0x94278c and 0x9427d8. For each of the 38 object PC32 entries the expected
signed word is the initializer address plus addend minus the entry VA.
Adding that word to the respective switch base lands on an instruction
boundary in the initializer. Each flipped low bit fails the word check.
Two LEAs at 0x5bee2b9 and 0x5bee519 independently select 0x64bff60.
The provider table matches the zero, zero, one header and 18 method
relocations in order. In particular slot +56 selects 0x5beb600.

## Compiler comparisons and inferences

[Static log](offline.log) and [saved-IR check](loop.py) show why the
partition matters. In the 15-unit build, LLVM's imported mul_affine
still calls BitIteratorBE::new and next. In the default 16-unit build
the same intermediate function already contains shifts and a bounds
check. Both final functions inline this chain. At +866 the target
and 15-unit object use xor eax,eax before the loop. The default object
uses xor ebp,ebp and tests bpl at +879. Its bn254_g1_mul grows to
1,258 bytes against 1,201 at 0x5beb600..0x5bebab1. The early iterator
expansion is associated with the difference. The exact partition or
optimization history of the original compiler remains unknown.

Each control below repeats the final ThinLTO pass. All unaffected root
objects have identical function bytes to the 15-unit build. Unequal
extents receive no aligned credit. The release controls change resolved
transitive dependencies too. The hash and KZG controls enable the named
revm-precompile feature. The short labels identify separate probe packages.

| Control | Root matches | Differences |
|---|---:|---|
| [Default units](default.bin) | 41 | Only 0x5beb600 |
| [Alloy 1.5.2](aold15.bin) | 39 | Initializer 5,586 bytes, KZG wrapper 0x5c3ae10 146 vs 410, 0x5beb600 1,258 |
| [Alloy 1.8.1](alate15.bin) | 42 | No discrimination on these roots |
| [c-kzg](akzg15.bin) | 41 | Provider +104 at 0x5bebb30 153 vs 3,550 |
| [hashbrown](ahash15.bin) | 35 | Initializer 4,888 bytes and six provider gaps listed in the log |

The observed provider supports the build without c-kzg here. These
results do not identify a unique Alloy release or prove an unmodified
fork. The locks are controlled probes of public sources.

## Helper limits

Direct PLT32 and GOTPCREL symbol references into the same crate's final
objects give two disjoint helper sets. Counts deduplicate by target VA.
The 15-unit build qualifies 23/28 initializer and wrapper helpers and
25/28 provider helpers. The six local callees of bn254_g1_mul qualify,
including 0x5c04400 and 0x5c04dd0 at fields +919 and +935.

* The two insertions at 0x5c06630 and 0x5c06830, reserve routines at
  0x5c06b20 and 0x5c06f50 and pairing helper at 0x5c1b070 have unequal
  extents. All five qualify with default units. That build qualifies
  28/28 helpers for the initializer and wrappers and 24/26 from the 17
  qualified provider methods. No edges are inferred from its unequal
  bn254_g1_mul.
* Multi-pairing at 0x5c331e0 also recovers with default units. Both
  builds miss 0x5c1e640 and 0x5c1eae0. The 173-byte cleanup loop at
  0x5c37280 matches raw. At 0x5c1a260 four TPOFF32 fields identify the
  foldhash thread-local seed with target displacement -1400. These two
  helpers have text checks only. TLS placement is unresolved.
* External references are listed separately. Recursive callees, indirect
  calls, additional data bindings, CIEs, personalities, full target LSDA
  bounds and linked placement remain open. No new registry credit or
  gate change. This experiment tests joint provenance of previously
  measured windows, including the [registry](../RE-002-node115-revm-precompiles-link/README.md).
  Next compare the two secp helpers across the target's k256, p256 and
  secp256k1 feature sets while retaining the 42 root checks.

## Reproduce

Run from repository root on Linux x86-64. Use the Cargo cache including
the release controls, rustc and Cargo 1.95.0, GNU find and sed, Python
3.12.3, pyelftools 0.33 and Capstone 5.0.7. Start with fresh work/i22joint.
The first two scripts are prerequisites only if work/i17defaultv1 is
absent. The build shares the earlier Cargo target directory and forces
two fresh final passes per configuration. It uses opt-level 3, overflow
checks, ThinLTO and saved intermediates. The IR reader uses rustc's LLVM
22.1.2 on compiler output. No probe or captured binary is executed.

```sh
bash research/work-items/RE-002-revm-msm-zeroize/build.sh
bash research/work-items/RE-002-revm-output-slots/build.sh
p=research/work-items/RE-002-revm-joint-config
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, elftools, capstone; print(sys.version.split()[0], elftools.__version__, capstone.__version__)'
sha256sum -c "$p/locks.sha256"
python3 "$p/joint.py"
python3 "$p/loop.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write to joint.py to regenerate the JSON and concatenated object
bodies. Each source_offset is relative to the binary for its configuration.
