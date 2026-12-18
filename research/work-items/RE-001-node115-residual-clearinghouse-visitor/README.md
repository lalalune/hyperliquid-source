# RE-001 #3929 — Vec visitor for the Clearinghouses sequence

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8c8c7668f2. Empty-attribution residual 0x3899fe0. One dependency
window for vendored serde_core, allocated to foundation. The element is a
layout probe. This supplies no first-party schema or identity gate.

## Reproduce

At repository root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
binutils and rustc 1.95.0 (59807616e, LLVM 22.1.2), run

```sh
p=research/work-items/RE-001-node115-residual-clearinghouse-visitor
(cd "$p" && sha256sum -c MANIFEST.sha256)
root=$(mktemp -d work/visitor.XXXXXXXX)
bash "$p/build.sh" "$root"
python3 "$p/check.py" "$root"
objdump -d -Mintel --start-address=0x3899fe0 --stop-address=0x389a27d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d93110 --stop-address=0x3d931ba artifacts/node/115/hl-node
```

The script copies RE-008-alt-state-type-decoders/harness/state to work/
at the same depth and reuses its vendored Cargo.lock and release profile.
It appends layout.rs to the temporary library and instantiates just the
Vec<ClearinghouseLayout> reader through use_it. The build uses offline,
locked Cargo with four jobs, then two independent rustc ThinLTO links
against that library with 16 codegen units, checked overflow and opt-level
3. It shares the MIT driver in RE-001-node115-residual-perp-visitor and
the RE-002 jem_abi rlib. No captured or compiled binary is run. Allow
about 1 GB for the temporary build. The optional check.py flag --register
writes the measured files and updates the vendored shard via the repository
writer. Stage the packet before make catalogue.

## Evidence

Coordinates are ELF VAs, exclusive ends. FDE 0x3899fe0..0x389a27d is 669
bytes (file offset 0x3898fe0). At 0x2f4d668 in 0x2f4d3e0..0x2f4de88 the
array path calls the visitor. See RE-008-user-states-msgpack-root-115 for
the Clearinghouses and cls strings, sibling map path and outer field
chain. Here check.py verifies the caller and inner call independently.

At 0x3899ff9 the count is compared to 0x329, the floor of 1 MiB divided by
0x510. The zero-length path skips allocation. At 0x389a014 capacity is
multiplied by 0x510. The call at 0x389a09e reaches 0x3274e70, followed
by a high-bit sentinel test and overflow branch at 0x389a0c2. The three
indirect calls via r12 use memcpy from slot 0x64df508. At 0x389a1a6 and
0x389a225 the cleanup path advances by 0x510 before calling 0x3d93110.
That helper walks 32-byte rows through the first vector, frees nested
buffers, then tests the marker at +0x30.

The layout is an inference for this specialization only. Its prefix models
the nested allocation and a hybrid map at +0x30. The offsets +0x378,
+0x408 and +0x4a0 are consistent with the independent 0x510-stride probe
in RE-001-node115-residual-star-collect. Constant assertions check them.
The remaining arrays represent opaque storage. The field types and wire
order of the stand-in are unverified. No claim is made that it would
deserialize real state. The measured specialization is serde_core 1.0.229
VecVisitor::visit_seq with rmp-serde 1.3.0 SeqAccess and ReadRefReader.

## Results and limits

bodies.bin is the unmodified full STT_FUNC. comparison.json records the
raw difference offsets, hashes, incoming instruction, FDE, LSDA, symbols,
and all 16 relocation operands. Both builds agree. 609/669 bytes agree
raw and 605/605 outside four-byte R_X86_64_PLT32 or R_X86_64_GOTPCREL
fields with addend -4. The verifier checks target displacements, relative
slots, memcpy import, unwind PLT, CFI except the CIE and linked PC/LSDA
references, and all 72 LSDA bytes. It rejects truncation, one-bit changes
to individual operands and sampled non-relocation bytes.

The other visitor over copied bytes measures 655 bytes. A preliminary
probe with oracle_hip3::Clearinghouse from the harness measured 685 bytes,
stride 0x570 and capacity bound 0x2f1. Neither earns credit. There is one
relocation-qualified window and zero whole raw matches. The actual record
decoder and drop bodies, linked data, personality, vtables, transitive
helpers and complete ELF remain open. Next determine the 96-byte size
difference by comparing the field access offsets in 0x3274e70 and the
cleanup at 0x3d93110 against the harness record.
