# RE-005 #3917 bridge invalidation fold placement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
started on 2cf2080ba744ff67215e650b34be837da79db7bc and replayed on
f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c.

## Reproduce

Run `bash research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-fold-relocations/run.sh`
from repository root on Linux x86-64. Use Python without optimization.
The existing MIT RE-009-i3923-bridge-message-token-fold-115 harness builds
twice with fresh Cargo homes and output directories, vendored sources,
cargo +1.95.0 rustc --release --offline --locked --lib with -Csave-temps
and -Csymbol-mangling-version=v0, ThinLTO and two codegen units. Only the
relocatable object's function and its RELA records enter the comparison.
No captured execution. See [offline.log](offline.log) for hashes, toolchain,
raw hex, differences and both placements.

## Evidence

Change types: non-ui
Test results: Two builds agree including all five relocations. Each gives 267/287 raw object bytes and 287/287 after placement with no mask.
Proof of change: The earlier fold record resolved destinations from target operands and excluded 20 bytes. Here place.py derives the displacements independently of those operands and checks them against the target. Five wrong bindings and a changed fixed bytes discriminant fail per build.
Runtime logs: [offline.log](offline.log)

ELF VAs and actual FDE bounds are in the log. Direct calls connect
0x4526c36 to 0x44e6c40, 0x44e6c88 to 0x3da7c40 and 0x3da7cf4 to
0x3d3a240. The last function ends at 0x3d3a35f exclusive. The conversion
allocates 32 bytes per message, emits tag 1 at 40-byte stride, and
releases the source on both normal and unwind paths. Names are inferred.
For the four GOTPCREL fields use the allocator, sized free and error
entry identities from RE-011-node115-bridge-identity-batch-8 and find
their RELATIVE records in .got. For PLT32 find _Unwind_Resume through
.dynsym, .rela.plt and the RIP-relative stub jump. In each case apply
the object's signed addend to the binding VA minus the field VA.
The historical full mangled probe name was absent on this host. Select
the unique v_from IntoIter fold, preserving the actual name in the log.

## Limits

Controller candidate for existing node115-i3923-bridge-token-fold-3d3a240
only. Replace the prior masked comparison with the placed result if reviewed.
No additional extent, helper implementation identity, external unwind
binding at runtime, complete linker layout, ELF equivalence or gate claimed.
Next check the count and null-allocation exits from the caller with
synthetic boundary inputs.
