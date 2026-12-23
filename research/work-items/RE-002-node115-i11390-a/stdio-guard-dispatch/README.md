# RE-002 #11390 • Which guard and which stream does write_fmt use?

Foundation, rust-std, Linux x86-64 ELF VAs on node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cb2c2e8c4e184584124cc394c5b73cb6db23aa57.

## Evidence

Change types: non-ui

Test results: Two matching static runs with Python 3.12.3, pyelftools
0.33, GNU ar 2.42 and published rustc 1.95.0 Linux x86-64 libstd
(MIT OR Apache-2.0). Reuses the pinned object replay via personality-dispatch
and the existing rt_tokio_tls_net ThinLTO comparison in
RE-002-node115-rust-tls-runtime-census. No rebuild or target execution.

    d=research/work-items/RE-002-node115-i11390-a/stdio-guard-dispatch
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log retains both candidate and target hex, half-open
PC bounds, slot and PLT evidence, relocation offsets, object and target
frame bytes, and decoded call sites (start, size, landing pad, action).
BODY and FDE use the sibling personality-dispatch format.

Proof of change: Import-only matching left both 0x163abc0 and 0x5c74d00
viable for the guard. The TLS census retained two stream names for
each caller. The LEA field at +174 and RELATIVE writer at table +24
select distinct write_str methods. At 0x5caaba0, table 0x64c2e90 selects
StdoutLock at 0x5ca5c20 (68/68 nonrelocation bytes in 80). At 0x5cab980,
0x64c2e60 selects StderrLock at 0x5ca5ba0 (103/103 in 127). Swapping
tables fails the FDE lengths. ADAPTER lists every masked offset.

## Implementation and comparison

Both callers use the same libstd guard section in both cleanup paths.
Object PLT32 fields +404/+439 become +389/+424. All four E8s reach
0x5c74d00 and reject the other hit. Each cleanup resumes via 0x63f0a50.
The guard decrements recursion at +12, clears the owner on last release,
exchanges zero at +8 and wakes one waiter via syscall only for old state
two. Unique syscall GLOB_DAT placement gives 53/53 versus 50/53 raw.
Its 20-byte FDE matches after PC and CIE placement.

The 457-byte sysroot bodies and 442-byte census body have identical
tails from +189 and +174 respectively. Apply the 15-byte shrink to the
range, DW_CFA_advance_loc2, seven call site starts and nonzero landing
pads per caller. Preserve lengths, actions and remaining bytes. Place
CIE, PC and LSDA references. Both frames (96 bytes) and both exception
tables (104 bytes) agree without masks. Mutations to records, calls,
adapter code, PLT and GOT fail.

Each census body matches 369/442 raw. Test all 442 bytes with the
observed TLS local-exec offset -1056 and six fixed destinations per
caller. For the other fourteen fields, resolve the corresponding peer
reference and predict the displacement at this PC. FIELD records identify
these dependencies. This checks shared placement consistency only.

## Results and limitations

Controller candidates are node115-sysid-5c74d00 for placed comparison,
the three FDEs and two LSDAs for metadata review, and a label correction
to Stdout at node115-rust-tls-rt-rust-std-5caaba0. Preserve the original
census candidate history. No independent full caller credit, exclusive
generic type claim, runtime equivalence or gate. Next resolve the nine
adapter relocations including the separate write_all destinations.
