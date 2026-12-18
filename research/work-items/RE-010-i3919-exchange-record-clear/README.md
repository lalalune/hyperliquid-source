# RE-010 #3919 | Does 0x241b0a0 free the exchange record vector?

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Exchange allocation, reference 2e3471585bbfe0f4a84e590651dd92da70a1102a.
One Rust alloc window, no gate change. Addresses are ELF VAs.

## Evidence

The call at 0x2c243e7 inside 0x2c22790..0x2c25154 passes RSP+0x4b8.
The entire FDE 0x241b0a0..0x241b117 loads the data pointer and old
length at +8 and +16, then stores zero to +16 at 0x241b0b3 before
any destructor call. Zero length returns without touching the buffer.
The loop advances by 712 bytes. It calls 0x242b530 at 0x241b0d0.
The exception table routes failure to +70, where cleanup continues
with the next element. It calls the same destructor at 0x241b0ff
and then resumes at 0x63f0a50. A second failure reaches +113 and
uses the panic-in-cleanup slot at 0x64df4c0. Neither route releases
the vector's backing allocation. An enclosing owner can release it later.

## Implementation and comparison

The probe adds clear.rs to the eight-slot model in
[flush-records](../RE-010-i3919-exchange-flush-records/README.md).
Two builds agree. Vec::clear produces a 119-byte STT_FUNC, 105 raw-equal
bytes and 103/103 equal outside three PLT32 and one GOTPCREL fields.
S-P-4 placement matches all 119 bytes. Both loop calls refer to the
same compiler symbol. The emitted 1197-byte destructor has the same
object body hash and relocation shape as the 0x242b530 comparison.
The 32-byte CIE, 64-byte FDE and 24-byte LSDA place exactly.

The checker rejects changed extents, one low-bit flip at every byte,
changed symbols and changed addends. The 696-byte alternative changes
both stride immediates at +41 and +88. A full equal-size FDE search
also finds 0x593d760 outside those relocation fields, but both calls
there reach 0x5948db0. Only the directly called exchange site counts.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2). The event builder runs cargo
+1.95.0 rustc -j 4 --quiet --release --offline --locked -p exch --lib
with -Csave-temps, 16 CGUs, ThinLTO, opt-level 3, overflow checks and
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all".
The temporary copy enables the extra record case directly. Static only.

    p=research/work-items/RE-010-i3919-exchange-record-clear
    python3 "$p/census.py" >work/record-clear.log
    cmp "$p/offline.log" work/record-clear.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x241b0a0 --stop-address=0x241b117 artifacts/node/115/hl-node

census.json retains the caller bytes, control, frame records, target
and object relocations. bodies.bin is the unplaced object code.
Runtime unwind internals, downstream helper discrepancies documented
in flush-records, nominal types and whole-component identity remain
open. Next recover which caller states retain this empty allocation.
