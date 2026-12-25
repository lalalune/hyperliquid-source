# RE-009 #3910 · Storage error destructor placements

**Five complete Rust sections match all 626 bytes of Linux x86-64 node #115.**
The only image is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All work was offline and static. Neither the node nor the linked comparison
programs were run. These functions belong to the vendored dependencies in
Foundation. No Storage ownership, standalone indirect-site closure, DATA
windows or whole-node progress are claimed.

[previous.json](previous.json) retains the five previous rows at
`adc54fc1c17fb4d8795bd575c07a482e92eecb29` and the older stage of
`0x169af40`. The two former FDE twins had inherited a timestamp label.
Their table evidence differs. The replay keeps every earlier record under
`prior_candidate` and keeps the original IDs, addresses and ownership.

| #115 drop | Probe family | Constructor | ErrorVTable | Front method | Boxed cleanup | Prior raw | Raw placed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0x14cb790 | String message | 0x14cc590 | 0x63fa198 | 0x14cbd80 | 0x14c4960 | 91/114 | 114/114 |
| 0x14cb850 | std::io::Error | 0x14cc070 | 0x63fa3a8 | 0x14cbce0 | 0x14c5540 | 74/101 | 101/101 |
| 0x169af40 | RocksDB-compatible Error | 0x1696070 | 0x6408ba0 | 0x169afc0 | 0x1695d00 | 110/114 | 114/114 |
| 0x2a01a40 | String with Once diagnostic | 0x2a020b0 | 0x6444bb8 | 0x2a01ee0 | 0x29e1900 | 143/183 | 183/183 |
| 0x4ecddc0 | String message | 0x4ece2a0 | 0x649e478 | 0x4ece1a0 | 0x4e4e1f0 | 91/114 | 114/114 |

The five original Rust sections have 489 matching bytes with 35 unresolved
four-byte fields. The immediately prior candidates have 509 raw matches
and 30 masks covering 120 bytes. Five fields at 0x169af40 were already
placed. This replay recomputes all 35 displacements. It checks every
earlier field and every earlier unmasked byte again. No masks remain in
[placed.bin](placed.bin). The 117 newly equal bytes and 120 retired mask
bytes differ because some previously masked bytes already agreed.

## Predict first

[errors41](../RE-009-i3910-errors41/) traced producer and cleanup paths
and captured unlinked Rust objects. Its observed operands are excluded
from address prediction. Only its ET_REL compiler capture is read here.
[wave540](../RE-009-i3910-wave540/) supplies ELF authentication and the
redaction routine. [predict42.py](predict42.py) supplies the new placement
rules. Prior observations informed the hypothesis. This is a reproducible
withheld-input test on one known image.

1. Authenticate the image. Replace every byte of all five complete FDEs
   and six additional test FDEs before building the parsed view. Remove
   their FDE starts from searches and reject witness ranges overlapping
   any held body. Recompute using both 0xa5 and 0xcc. The two outputs must
   be identical. [prediction.json](prediction.json) was frozen before the
   comparison with SHA-256
   `d82422953912e01ba8ef2045bf9541f8b1800772be20401a29c2669f883562fe`.
2. A unique R_X86_64_RELATIVE reference to the withheld first method
   identifies a six-method table. All six words must be zero in the file
   with individual relative relocations. The compiler borrow, boxing,
   downcast and no-backtrace methods identify both 88-byte dyn Error
   tables, their layouts and three TypeId constants. Each Display
   supertrait agrees on drop, size, alignment and formatter. Select the
   constructor by its entire masked body and reference to the same table.
   Its unwind helper must also be the first method of the boxed table.
3. Match the front destructor and boxed cleanup against their own Rust
   sections using all non-relocation bytes. Group references by the
   compiler symbol and relocation kind. Require two distinct witness
   origins and one destination for **each** role. These witnesses share
   compiler assumptions. They are disjoint from the withheld owners.
   Verify the helper body and use its additional references only after
   selecting it. The I/O payload also appears in the inner Error and
   Display tables. Panic-on-cleanup uses the constructor and cleanup.
   The Resume PLT stub has an independent JUMP_SLOT for
   `_Unwind_Resume`. GOT destinations retain their individual RELATIVE
   slots and resolved FDEs. See each field's witnesses and the resolved
   slots in the prediction.
4. Insert only four-byte Rust ET_REL displacements, using
   `S + A - P` with `A = -4` for PC32, PLT32 and GOTPCREL. The latter
   two use the selected stub or direct call target and GOT slot,
   respectively. Check that each original field is zero, in bounds and
   disjoint. [verify42.py](verify42.py) reveals the target only after
   reproducing the frozen plan. The generated report records observed
   and predicted destinations separately.

The three main LazyLock selections are 0x1553950, 0x16990a0 and
0x582ae20. Six 316-byte FDEs have the qualifying helper shape.
The short-profile Vec release selects 0x2325e00 among two 246-byte
matches. The literal at 0x602708 and location at 0x64450b8 each had
36 matching copies. The front and cleanup methods agree on both
addresses. The linked diagnostic is `internal error: entered unreachable code: invalid Once state`
in the compiler's `library/std/src/sys/sync/once/futex.rs`, line 91,
column 18. The literal contents alone leave the copy ambiguous.

For the RocksDB-compatible receiver [capture42.py](capture42.py) follows
the typed conversion, constructor, six named methods, both error tables
and cleanup. The disjoint inner Debug function at 0x1695dc0 matches its
177-byte Rust body outside the compiler fields, including references to
`Error` and `message` at 0x47b3cc and 0x47b3d1. The description,
inner destructor, From conversion and 24-byte payload layout agree.
**The two compiled TypeIds differ** from the node. Both show the inner
and downcast IDs coincide, unlike the timestamp String candidate. This
is structural support for the RocksDB hypothesis with different metadata.
It cannot establish the precise original crate identity. The address
selection still requires both disjoint destructor witnesses.

## What falsifies the placement

[comparison.json](comparison.json) retains the six additional held-out
comparisons, including both failures. The same rule gives 629/645 bytes,
35/39 fields and four complete tests. There is no credit or replacement
for these six rows.

| Additional owner | Result | I/O projection |
| --- | --- | --- |
| 0x16bfa30 | 114/114 | String |
| 0x3f46c20 | 91/101 | Predicted 0x4232440, observed 0x3f38b20 |
| 0x3f46c90 | 114/114 | String |
| 0x477a990 | 114/114 | String |
| 0x477aa10 | 95/101 | Predicted 0x4775060, observed 0x477a7e0 |
| 0x4ecdcc0 | 101/101 | Matched 0x4e509c0 |

The two negative I/O owners use MOV instead of LEA at +0x17 and +0x3a.
Their two references at +0x1b and +0x3e select a separate 206-byte
payload. The opt-level 3 control has exactly this form. Its allocation
failure path still uses the 209-byte cleanup. The construction wrappers
at 0x14cc980, 0x4303420, 0x4775ea0 and 0x4ece740 all select the cleanup
copy on failure. This is why neither the TypeId nor the cleanup path can
universally identify the normal owner call. The positive I/O prediction
assumes the address-taking compiler form.

The primary pass rejects all 626 single-byte flips, 126 wrong destination
choices including every +1 perturbation and alternative helper or literal
copy, all 20 single-witness role trials and all 20 conflicting-role trials.
Each of 30 previous masks admits a change rejected by the new raw check.
All five primary owners have the same compiler CIE, CFI including trailing
padding, personality, LSDA, call sites, type and filter records. The
linked FDE, CIE and LSDA locations are recorded separately. Some sibling
CFI programs differ only by terminal DW_CFA_nop padding. These deltas
remain in the pre-reveal witness list.

## I/O comparison after reveal

The opt-level 2 driver predicts the right owner but its payload helpers
are only 207 bytes. [fold.sh](fold.sh) builds a separate Rust control with
the allocator in an upstream rlib, a retained I/O constructor, and an
address-taken I/O payload destructor in another module. Rust 1.95.0,
opt-level 3, ThinLTO and two CGUs produce the same 101-byte owner and
two equal 209-byte local helper bodies together. The 146-byte constructor,
70-byte cleanup, 316-byte LazyLock and five other table methods also
match outside their compiler fields. [linked42.py](linked42.py) follows
real ET_REL references through both CGUs and direct destinations in each
of six shared-object links.

* GNU gold 1.16 with `--icf=all` folds both 209-byte copies to 0xd60.
  The owner at 0x1180, the boxed cleanup at 0x1000, the conversion failure
  path, dyn Error and Display all reach that one function.
* Gold with `none` or `safe` instead selects 0x11d0 and 0xd60. LLD
  22.1.2 keeps distinct functions in all three modes. A preliminary
  gold run with `--emit-relocs --no-relax` stopped at an internal
  `do_layout` error. The working gold commands use the ordinary
  relocation layout and `--eh-frame-hdr`.

The supplementary probe reproduces both the 101-byte section and the
209-byte section at 0x14c4d00 with the original symbol placements. Its
owner and payload compiler unwind comparisons also agree. The two
identical local payloads are counted once in this explanation and earn
no new registry credit. These controls show a possible folding mechanism.
The actual node linker's identity and flags remain unknown. The probe
links are symbol-only, leave external imports unresolved and are not
executable tests or attempts to rebuild the full node. Their evidence
is [linked.json](linked.json). The earlier 207-byte dissent and the
two failed predictions are unchanged.

## Reproduce

Use the repository root, Python 3.10 or later, and the authenticated
node artifact. [inputs.sha256](inputs.sha256) pins the historical source
and evidence dependencies, including the staged errors41 compiler inputs.
The optional Git check below verifies the five original rows against the
stated commit. The ordinary replay requires no access to mutable registry
shards.

```bash
p=research/work-items/RE-009-i3910-errslots42
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
sha256sum -c "$p/build.sha256"
scratch=$(mktemp -d)
python3 -B "$p/predict42.py" "$scratch/prediction.json"
cmp "$scratch/prediction.json" "$p/prediction.json"
python3 -B "$p/verify42.py" --historical --propose "$scratch/replacements.json"
```

For full offline compilation use Linux x86-64, rustup 1.95.0,
GNU ar and gold from Binutils 2.42, rust-lld 22.1.2 and the same
vendored inputs. Cargo needs a native C linker. The licensed inputs
are anyhow 1.0.86 and shlex 1.3.0, the MIT comparison driver and
allocator adapter, and the Apache-2.0 RocksDB Error source selected by
[the existing RocksDB probe](../RE-009-i3910-rocksdb-error-vtables/).
This extracts the error type and methods for a compile-only comparison.
It has no native database or live storage dependency. The driver builds
are opt-level 2 with eight units, opt-level 3 with eight units and
opt-level 3 with four units. The RocksDB comparison uses release
ThinLTO with 16 requested units. [rocks.json](rocks.json) also retains
the two concrete driver helper sections and panic data.

```bash
bash "$p/rebuild.sh" "$scratch/offline"
cmp "$scratch/offline/replacements.json" "$scratch/replacements.json"
```

[combined.log](combined.log) records the Linux rebuild and link controls.
[verify.log](verify.log) records the historical comparison.
[negative.log](negative.log) preserves preliminary profile diagnostics,
including the extra I/O address escape sweep from [io.sh](io.sh),
one-unit LTO alternatives, moving the allocator, narrowing constructor
users, holding Backtrace or Option, changing module partitioning, and
varying the inlining threshold. Those exploratory output sizes did not
select any primary field. The successful two-unit comparison and both
original driver profiles are reproduced directly by the combined command.

