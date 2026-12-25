# RE-002 #11390 · Default allocation failure hook and recursive failure

Foundation, rust-std and rust-core. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 5937d964f96a08e2f63561ce9e4283ded7dec3fb. ELF VAs throughout.

## Evidence

Change types: non-ui

Test results: Two identical replays from repository root with Python 3.12,
pyelftools 0.33, Capstone 5.0.7, GNU ar 2.42, Linux x86-64 rustc 1.95.0
(59807616e, LLVM 22.1.2). Use existing MIT OR Apache-2.0 sysroot objects
and RE-002-node115-thinlto-std-vendor-census output. No new build claim.

    set -eo pipefail
    d=research/work-items/RE-002-node115-i11390-a/oom-hook
    mkdir -p work
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log includes full instructions, object records,
source offsets, hashes, static message projections and exception sites.
Replays vec-error including its transitive local synthetic Rust test.
No captured execution or real allocation failure.

Proof of change: vec-error stopped at the indirect call. The registered
ThinLTO body now connects both diagnostics to the byte Vec layout size,
stderr writer, guard and cleanup. At 0x5c9ada7 an atomic exchange sets
the zero-initialized byte at 0x650005a to one. A previous nonzero value
uses 0x4443c8, then jumps directly to the epilogue. This is a shared
flag. A concurrent failure can also take this path. No reset in this
function. The first failure uses 0x430e1e and takes the backtrace lock.
Both store RSI and pass a pointer to it with the formatter via 0x64df6c8.
The object requests usize but the linked comparison at 0x1689420 names
u64. Both symbols occupy section 905 offset zero length 266 of the
same libcore object. ALIAS and LINK independently check these extents
and the linked bytes. Neither name uniquely identifies this address.

## Implementation and comparison

Reject the published 360-byte body for direct placement. ThinLTO has
260/357 equal raw bytes and 357/357 after 28 signed S-4-P fields, no
masks. Two extra PC32 references pass 0x6500080 to guard drop on normal
and exceptional exits. Validate the other 26 roles in rlib order.
Five writes call 0x5cad560, also stderr table 0x64c3888 slot +72.
Each result passes to 0x5c731f0. The style index selects argument byte
zero, byte one, a literal hint (tag 157 for 78 bytes), or just unlock.
Recompute the four switch cells from compiled block starts. Unmodified
rlib offsets fail. Rebuild the 24-byte LSDA at 0x3ff8f4 from the changed
call boundaries. The protected interval [0x5c9ae2b,0x5c9aecd) unwinds
to 0x5c9aee5, drops the guard and resumes. The earlier diagnostic is
outside this region. Each check flips one bit at each byte in turn.

## Results and limitations

These are integration checks on registered intervals. No additional
registration or gate. Exact runtime failure ordering, external unwind
behavior and whole-ELF identity remain open. Next trace the producer
of the four style indices at 0x5c9af30 including cache races.
