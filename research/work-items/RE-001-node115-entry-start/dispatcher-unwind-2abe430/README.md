# RE-001 · #3929 · Startup dispatcher cleanup on two unwind paths

Component node-runtime, cross-module linkage. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static only.

## Evidence

The [entry comparison](../../RE-012-node115-whole-node-runtime-proof/README.md)
places the callback through its call at VA 0x2cd83a2. This packet follows that
edge into dispatcher FDE [0x2ae1690,0x2ae27b2) and compares an additional
complete FDE [0x2abe430,0x2abe465). The [offline log](offline.txt) records
GNU readelf frames, selected dynamic relocations, Capstone instruction bytes,
exception rows, compiler bytes and the placed comparison. All addresses are ELF VAs.

Two direct calls to the helper occur in the complete dispatcher linear decode.
The dispatcher's language-specific data area (LSDA) at 0x25e750 provides
two concrete ways to reach them if the originating call unwinds.

- The indirect call at 0x2ae1c56 lands at 0x2ae250b. A locked decrement
  through r15 skips a second indirect call for a nonzero result. On fallthrough
  or return from that call, 0x2ae252a passes rsp+0x2e68.
- The call to 0x2ac6f60 at 0x2ae2338 lands at 0x2ae24d0. It saves r15 at
  rsp+0x238 and increments the word at rsp+0x230 before branching to
  0x2ae271f. The call at 0x2ae2727 passes rsp+0x220.

The helper preserves the incoming address in rbx across a call through
0x64e17a0 (relative relocation to 0x5cfc620). Normal return tail-jumps
to 0x2ab8830. The first LSDA row directs an unwind to 0x2abe44c, which
saves the exception in r14, calls 0x2ab8830 with the same address and
resumes via the _Unwind_Resume PLT entry. A second unwind during cleanup
selects 0x2abe45f and slot 0x64df4c0 (0x1680cab). The compiler symbol
supports interpreting this as panic_in_cleanup. The Rust guard models
this obligation. Original type names and ABI declarations remain inferred.

## Reproduce

From the repository root on Linux x86-64 with Python 3, pyelftools 0.33,
Capstone 5.0.7, GNU readelf 2.42 and rustc 1.95.0 (LLVM 22.1.2).

~~~sh
d=research/work-items/RE-001-node115-entry-start/dispatcher-unwind-2abe430
python3 -B "$d/replay.py" > work/dispatcher-replay.txt
diff -u "$d/offline.txt" work/dispatcher-replay.txt
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

[Independent Rust](release.rs) has no Cargo dependencies. The [replay](replay.py)
uses rustc --edition=2021 --crate-type=lib -O -C relocation-model=pie --emit=obj.
Two temporary builds agree byte for byte. The PIC control yields 55 bytes with
indirect cleanup transfers. PIE produces 53 bytes. The five object relocations
use S + A - P, A = -4, with S the stated GOT slot for GOTPCREL or the direct
destination or PLT entry for PLT32. Before placement the fields are zero.
After placement all 53 bytes agree without masks. The 28 bytes of
.gcc_except_table.release agree directly at 0x25b8e8 including the action
and trailing zero bytes. Single-bit changes in the prologue, cleanup call
displacement and first landing-pad field all fail equality.

## Results and limitations

Propose only the 53-byte helper as a placed candidate and the 28-byte LSDA
as separate data evidence. The local cleanup function is a call-boundary
stand-in excluded from comparison. The placements are based on target xrefs.
No independent linker layout, complete CFI match, helper body identity,
dynamic execution, whole-ELF match or acceptance gate is claimed.
Next compare the first-stage body at 0x5cfc620 and resolve which fields it
consumes before the shared cleanup.
