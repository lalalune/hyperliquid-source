# RE-005 #3929 serialization, twelve-tag Vec writer at 0x542cc40

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2e06844673`. Static ELF and independently compiled Rust only.
One selected function. Identity remains open.

## Question and evidence

Why does the [prior writer](../RE-005-i3929-serialization-rebuild-envelope12-writer/README.md)
stop at 881 bytes with the same 21 calls as the 896-byte target?
Comparing the instruction streams isolates the discrepancy to tag 11
and its allocation path. Addresses below are ELF VAs. See the prior
[raw disassembly](../RE-005-i3929-serialization-rebuild-envelope12-writer/target.asm).

* Caller 0x58230c0 calls the size encoder at 0x58230fb (destination
  0x542cfc0) and the Vec writer at 0x582317a (destination 0x542cc40).
  The latter FDE covers [0x542cc40, 0x542cfc0). The checker verifies
  both instructions, the unwind index, extent, zR CIE and 51-byte
  CFA program. No LSDA is present for the writer.
* The dispatch reference at 0x542cc59 selects the table at 0x924120.
  The last signed offset points to 0x542cca3. Its tag constant at
  0x45a0e4 is 11. After the u32 call succeeds, 0x542ccbf loads eight
  bytes with MOVSD **before** checking spare capacity. The fast path
  stores XMM0 at 0x542ccde. With seven or fewer bytes free the writer
  spills and restores XMM0 across reserve at 0x542cf81, then resumes
  the copy. The old array build loads a general register after the
  capacity check and has no corresponding spill pair.

## Implementation and comparison

The reconstruction at `735cd47168` supplies the MIT model and probe.
`build()` verifies both source hashes, changes only the tag-11 field
to `f64` and writes `&b.to_le_bytes()` in that arm. A floating-point
payload is a plausible inference from register selection. No arithmetic
establishes its source type. The wire observation remains an eight-byte
copy. No production field type is changed.

Two fresh builds yield the same object function, relocation records
and unwind data. Of 896 unlinked bytes, 778 equal the target. All 760
outside 34 four-byte RELA fields agree. Exactly one FDE of this extent
matches. [records.json](records.json) gives raw differences, original
symbols, addends, hashes and the 12 separate table relocations.
[bodies.bin](bodies.bin) contains the unchanged object section.
No target operands are placed.

* The 13 PC32 fields address the table and twelve u32 constants.
  Each object table entry's symbol value plus addend minus slot offset
  gives its function-relative branch destination. All twelve agree
  with the target table, land on decoded LEAs, and reference the same
  tag values as their respective object constants.
* Twenty PLT32 calls bind to the seven direct helpers recorded in the
  prior [observations](../RE-005-i3929-serialization-rebuild-envelope12-writer/observations.json).
  Their target FDE extents and digests are rechecked. One GOTPCREL
  call uses slot 0x64df508 with a GLOB_DAT relocation for memcpy.
  No vtable dispatch is seen here. The checker verifies destinations
  independently of the masked byte count.
* The original array reproduces the prior 881-byte object exactly.
  An eight-byte integer with the same little-endian write also yields
  881 bytes. Controls flip one bit at both code ends, in all 34
  displacement fields and in every table entry. All 48 fail validation.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0 (59807616e).
The script invokes rustc directly with edition 2021, opt-level 3,
overflow checks, embedded bitcode for the model, ThinLTO and four
codegen units for the probe. No Cargo dependencies. Only temporary
builds under work/ are created by default. No probe or node is run.

```sh
p=research/work-items/RE-005-node115-serialization-envelope12-vec
python3 -B "$p/rebuild.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_envelope12_vec_115
```

The retained [output](offline.log) was generated with `--write --controls`.
Registration uses `python3 -B "$p/rebuild.py" --register` and `make catalogue`.

## Limits

The model's two boxed body delegates and slice writer are interface
stand-ins. No helper body, twin, final linked layout, full codec behavior
or additional data bytes receive credit. The source enum and field names,
native ownership and build graph remain inferred. Existing comparisons of [0x4e09fe0](../RE-005-node115-serialization-vec-writer-twins/README.md)
and [0x581f160](../RE-005-node115-serialization-forward-frame-encoders/README.md)
are separate builds. Next test whether using these implementations in
place of both delegates preserves the writer and both callee bodies.
