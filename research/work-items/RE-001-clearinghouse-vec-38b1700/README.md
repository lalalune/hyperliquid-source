# RE-001 #3906 — Does the JSON Vec visitor at 0x38b1700 read Clearinghouse rows?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 435cc5d468e809f5cc93ce1e7887c746b8ec16b3. Foundation research allocation,
one vendored-crates comparison. The bounded claim covers the outer serde_core
1.0.229 VecVisitor with serde_json 1.0.154 StrRead. The Rust driver and model
are in this packet. The element schema, linked helpers and component identity
remain open. No gate change.

## Reproduce

From the repository root on Linux x86-64, with fresh output names under work/

```sh
p=research/work-items/RE-001-clearinghouse-vec-38b1700
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" house-reader-a
bash "$p/build.sh" house-reader-b
python3 -B "$p/census.py" work/house-reader-{a,b}
objdump -d -Mintel --start-address=0x38b1700 --stop-address=0x38b1930 artifacts/node/115/hl-node
```

The two clean Cargo targets use the locked, offline dependency selection in
RE-001-node115-foundation-smallmap-content-wave5. See offline.log for hashes,
rustc 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
build.sh compiles house.rs as an rlib, then driver.rs at opt-level 3,
overflow checks on, 16 codegen units with local ThinLTO and a no-op linker.
The allocator ABI comes from RE-001-node115-l1map-sampler. No node or driver
is executed. census.py reuses the relocation and unwind readers in
RE-001-unvalidated-pairs-3b7cc20 and RE-001-node115-l1map-nested-rows.
Append --write to the census command only for regeneration. Then run
`python3 -B "$p/register.py"` to register via register_census_delta in
dep-vendored-crates-06 and stage the packet before `make catalogue`.

## Evidence

ELF VAs, ends exclusive. At 0x3fcf4b2 in [0x3fcf3f0,0x3fcf6b7),
`e849228eff` calls [0x38b1700,0x38b1930), FDE with LSDA at 0x2cf918.
The callee initializes a zero-capacity vector, calls 0x3f4cb30 at 0x38b1785
and tests two result bytes. One branch at 0x38b179a finishes the vector.
On the element path the call at 0x38b17c1 to 0x407a530 receives a length-13
name at 0x7d2512 and 19 strings at 0x648bc10. All 19 lengths and relocated
pointers resolve to the same ordered strings as the compiled derive, from
meta through znfn. census.json lists each address and string. The element
success path copies 0x500 bytes and two words, tests capacity at 0x38b1809,
grows through 0x64e6118 → 0x43bd1d0 if full, and appends 0x510 bytes.
On error 0x38b1829 writes a result with the high bit set in the first word
and drops accumulated elements via 0x3d93110. The growth unwind path drops
the pending element at 0x38b18c0 via 0x38fb820 and the vector via 0x38fecb0.
Calls through r15 use the memcpy import loaded at 0x38b1744.

## Implementation and comparison

The element model tests a 1296-byte stride, owned fields and a fallible
cleanup path. The set field follows the halted_assets lead in
RE-007-risk-clearinghouse-sequence. The other field types, including the
array under moh, are layout substitutes. The separate append instantiation
makes grow_one external to the reader. These choices reproduce the outer
loop but cannot establish the nested field types or original crate graph.

Both builds give 498/560 raw bytes equal and 492/492 outside 17 actual
four-byte object relocations (PC32, PLT32 and GOTPCREL, addend -4). The
checker verifies the original displacements against the listed target VAs,
the relative GOT entries and the memcpy dynamic symbol. No other masks.
bodies.bin holds the raw object function. census.json retains the raw target,
symbols, destinations, FDEs, CIEs and matching 68-byte LSDA. The CFI check
accounts for the CIE link, personality slot, PC and exception-table pointers.
There is no vtable operand in this window.

The equal-size Vec control loses the panic-in-cleanup call at 0x38b18c7
and differs at offsets 455 through 463 outside its 16 fields. Both one-byte
shifts, short and long bodies, and one bit flip at each of 560 positions
fail the placement comparison. The 560-byte twin at 0x267d5e0 agrees
outside fields but calls 0x1f5e410 for the struct. Its destination list
fails the selected binding. It receives no credit here.

## Results and limitations

Two registered helpers rechecked in these builds give 291/303 raw and
291/291 outside three fields for 0x3f4cb30, and 172/194 raw and 170/170
outside six for 0x38fecb0. The latter also calls 0x3d93110 twice.
No additional helper registration. The nested reader is 19393 versus 18835
bytes, the two element drops 550 versus 982 and 965. Their behavior and the
transitive allocation, panic, error data and unwind dependencies remain
unverified. Next compare the 982-byte slice element drop with the 965-byte
pending element drop using the fuller Clearinghouse layout. No runtime,
first-party byte or whole-ELF equivalence claim.
