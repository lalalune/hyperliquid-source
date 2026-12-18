# RE-001 #3929 — copied-byte sequence visitor at 0x38a3b90

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 53e331988e on origin/main. This is the empty-attribution ledger
row starting at 0x38a3b90. The measured body belongs to serde_core,
allocated under foundation as dependency vendored-crates. No gate change.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, binutils and rustc 1.95.0 (59807616e, LLVM 22.1.2).
Allow about 1 GB in work/. No captured executable or probe is run.

```sh
p=research/work-items/RE-001-node115-residual-perp-visitor
(cd "$p" && sha256sum -c MANIFEST.sha256)
root=$(mktemp -d work/visitor.XXXXXXXX)
bash "$p/build.sh" "$root"
python3 "$p/check.py" "$root"
objdump -d -Mintel --start-address=0x38a3b90 --stop-address=0x38a3e0c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2f43040 --stop-address=0x2f434ae artifacts/node/115/hl-node
```

build.sh copies the MIT RE-008-alt-state-type-decoders state harness at
the same path depth under work/, keeping its Cargo.toml, Cargo.lock,
vendored patches and profile. It substitutes the single
Vec<trackers::PerpDex> instantiation in the temporary exercise function.
Cargo builds the library offline and locked with four jobs. Two rustc
ThinLTO builds of probe.rs use the same library, separate output directories,
16 codegen units, opt-level 3, checked overflow and the existing jem_abi
rlib. The checker reads the saved post-LTO relocatable objects. The symbol,
instructions, relocations and exception records must agree between builds.
Use the additional check.py flag --register only to write comparison.json,
bodies.bin and update the registry through the shard writer. Stage the
packet before running make catalogue.

## Observations

The actual .eh_frame FDE spans ELF VAs 0x38a3b90..0x38a3e0c, 636 bytes
(file offset 0x38a2b90 in .text). The incoming call at 0x2f434a4 belongs
to 0x2f43040..0x2f43ae8. Its caller builds (start, end, 0) at stack
offsets 0x40, 0x48 and 0x50 after checking a byte length. The measured
body caps the initial count at 0x800 and scales by 512. The unit input
at 0x38a3c75 is a single byte. Its conversion call at 0x38a3c80 goes
to 0x4201640. The three calls through r12 use memcpy loaded from slot
0x64df508. The count overflow path at 0x38a3d89 references 0x6473f88
and the add-overflow slot 0x64df520.

The relocated Location points to a 64-byte filename at 0x4366e1 ending
in serde_core/src/de/value.rs, line 1096 column 17. The independent
object references the same line and column in the vendored 1.0.229 file.
The source statement increments the count in SeqDeserializer. The
remapped filename differs in prefix and length (67 bytes). check.py
follows both file references and preserves the record bytes and target
path hash. This data evidence and the compiled VecVisitor::visit_seq
specialization over Copied<slice::Iter<u8>> with rmp_serde error type
support dependency ownership. The 512-byte layout fits the harness's
PerpDex type and the existing drop probes at 0x3d90a50 and 0x38f9d40.
Neither the original field schema nor the caller's concrete Rust type
is established by that fit.

## Comparison and limits

The complete STT_FUNC supplies bodies.bin. comparison.json retains both
hashes, raw differences, object symbols, all expected target operands
and unwind records. One relocation-qualified window, zero raw-equal
windows. 569/636 bytes agree raw and 564/564 agree outside the 18
four-byte relocation fields. Only object PLT32, GOTPCREL and PC32
operands with addend -4 are masked. The checker verifies each target
displacement, six relative slots, the memcpy import and the unwind PLT
binding. It rejects truncation, selected opcode mutations and one-bit
mutations in every relocation field. CFI bytes match after excluding
the linked CIE, PC and LSDA pointer fields. The 76 LSDA bytes match.

The other visitor in this build uses rmp_serde SeqAccess and measures
666 bytes. A preliminary build with jem_abi as a local module emitted
628 bytes for the copied-byte case, omitting sized-free arguments.
Neither result is registered. No data placement, original dependency
graph, external function identity, transitive helper closure, vtable,
full unwind or whole-ELF equivalence is claimed. Next compare the
separate 0x3899fe0 visitor with a 0x510-byte element and SeqAccess.
