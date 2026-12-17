# RE-002 #3929 · rust-core num · IntErrorKind Debug

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and catalogue revision `b7afab26968638c5f50e58fd5f8796fe725a398a`.
Can the two data references in each residual formatter be linked from an
independent Rust probe and all five discriminants checked?

## Observations

The [residual census](../RE-002-node115-sysroot-residual-census/census.json)
already classified both references per body as data-equal. Its saved bodies
match the new ThinLTO object before relocation. The catalogue already
qualified these windows with 39/47 bytes equal each. The new [linked.hex](linked.hex)
provides four exact replacements for coordinator review, 156 to 188 equal
bytes, zero new denominator bytes. Offsets count decoded bytes. Coordinates
are ELF virtual addresses before load bias. Each extent is 47 bytes.

| Existing ID | Start | Length table | Relative table | Offset |
|---|---|---|---|---|
| node115-rsc-1584db0 | 0x1584db0 | 0x468558 | 0x468580 | 0 |
| node115-rsc-1629bf0 | 0x1629bf0 | 0x46c768 | 0x46c790 | 47 |
| node115-rsc-5615b10 | 0x5615b10 | 0x92b450 | 0x92b478 | 94 |
| node115-rsc-5c4d2b9 | 0x5c4d2b9 | 0x944dc8 | 0x944df0 | 141 |

The fifth pair at 0x94c020 and 0x94c048 reproduces the already exact
0x5ccd5c0 sysinfo-walk window as a control only. The verifier decodes
the indexed FDEs from .eh_frame and disassembles each complete block.
The first two loads dereference a pointer and read a byte. Two RIP-relative
LEAs select tables indexed at strides 8 and 4. The signed 32-bit entry
is added to the second table base. The block ends with an indirect jump
through the pointer loaded from vtable offset 24.

## Reconstruction and limits

[Build provenance](../RE-002-build-provenance/provenance-115.json) records
rustc commit 59807616e1fa2540724bfbac14d7976d7e4a3860. The ELF comment and
installed x86_64-unknown-linux-gnu toolchain agree on 1.95.0. None of the
131 vendor or eight fork directories in the [inventory](../RE-002-node115-vendor-inventory/inventory.json)
is named core or rust-core. The independent [probe](probe.rs) uses the
distributed sysroot ([Rust notices](../RE-002-node115-std-census/rust-COPYRIGHT),
[MIT](../RE-002-node115-std-census/rust-LICENSE-MIT)). Plain -O emits 43
bytes with a GOT reference to Formatter::write_str. ThinLTO with one
codegen unit emits the observed indirect dispatch.

The verifier finds five length vectors in .rodata using the object section,
pairs them in address order with the five selected FDEs, and assumes
adjacent relative tables. It uses the nearest preceding contiguous first
four object strings and the observed shared Zero placement at 0x459e38.
It verifies the string bytes and regenerates the five relative entries per
table and both code displacements from object R_X86_64_PC32 records using
S + A - P. No target instruction fields are copied or masked. Placement is
target-specific. This supports IntErrorKind Debug semantics for all five
valid tags. Original crate ownership, fork status, global flags, dynamic
writer destination and whole-node identity remain open. A next step is to
trace caller formatter construction to constrain the writer vtable.

## Offline replay

From the repository root with the indexed capture, base commit, Python
3.12.3, pyelftools 0.32, Capstone 5.0.7 and Rust 1.95.0 installed, run

```sh
p=research/work-items/RE-002-node115-dep-rust-core-num-proof
make doctor
make verify
python3 "$p/verify.py" > work/num-replay.log
cmp work/num-replay.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Raw output](offline.log) includes the failed plain build comparison,
source and linked bytes, FDE addresses and all string destinations. Each
window rejects single-bit mutations of its relative table, LEA displacement
and vtable displacement using the same byte comparator. Neither the capture
nor the compiled probe is executed. No registry or milestone change.
