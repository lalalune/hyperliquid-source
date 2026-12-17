# RE-010 #3920 RegisterAsset creation class

dex-registry, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base bdff81bce1284c9b5b4bdf698ff15d81d9574725.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) from repository root with
`bash research/work-items/RE-010-node115-dex-disable-precedence/registration-class/replay.sh`.
Rust/Cargo 1.95.0 locked offline, binutils 2.42, Capstone 5.0.7,
Python 3.12.3. Static only.

Proof of change: Follow [both callers](../registration-prefix/README.md)
into ELF VA FDE 0x2c46270..0x2c472b3 after prefix success. Exchange RSI
and deployer RCX spill to stack +0x10 and +0x28. Non-sentinel selects
0x2c46675. A zero 16+4 byte deployer jumps straight to 0x2c46957.
Otherwise the copy goes to RSI for 0x2a8a770, with exchange in RDI.
That FDE compares a singleton key at row +0x48, or probes multiple rows
and checks the index before selecting base + 96*i + 8. Misses can use
the global fallback. The Rust callback supplies the effective result
byte +0x3c, leaving hash, fallback initialization and invalid indices open.

Class 4 selects CMP byte +0x7b8,0. Otherwise SETB after CMP AL,2
feeds OR with byte +0x7b9. MOV at 0x2c4694c preserves ZF for JE
to the 0x180 output store. Existing rows bypass this specific check.

Test results: Base lacks check_creation_class. Patched src/dex-registry
passes 7 debug and 7 release tests including zero and existing bypass.
compare.rs matches the instruction-derived static model for 6400/6400
nonzero cases (5130 continue, 1270 denied). Changing class, cutoff or
flag order flips 16, 5 or 2032 results. No compiled comparison, masks,
registration or gate request. Next resolve the indirect call at 0x2c46968.
