# RE-002 #3929 · GlobalContext dispatch in Linux x86-64 node #115

Target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. This packet adds a static
verifier, its compact stdout, this evidence and a relative checksum manifest.
No registry changes. The coordinator can review two replacement attributions
and four data candidates below.

## Question and result

The [vendor inventory](../RE-002-node115-vendor-inventory/inventory.json)
lists only src/context.rs for the plain directory. The [build provenance](../RE-002-build-provenance/provenance-115.json)
leaves its version null. The catalogue has no address seeds. The existing
[copy comparison](../RE-001-node115-exact-copy-registration/differing.json)
uses signal registration as the exemplar for both shims and leaves the type
open. The [initializer comparison](../RE-001-node115-secp-global-contexts/README.md)
already identifies both closures and observes both shim edges. Here we test
the actual secp256k1 compiler shims, their CFI and the inlined consumers.

| Probe crate | Caller FDE starts | ONCE (4 bytes) | table (40 bytes) | shim (18 bytes) | closure | CONTEXT |
|---|---|---|---|---|---|---|
| 0.31.1 | 0x143b4a0, 0x5c1e640 | 0x64fe3f0 | 0x64c1d28 | 0x5c4e200 | 0x5c4e0c0 | 0x64fff48 |
| 0.30.0 | 0x14353b0 | 0x64fe3f4 | 0x64c1de8 | 0x5c4e380 | 0x5c4e240 | 0x64fff50 |

The registered SignedAuthorization::recover_authority and revm-precompile
ecrecover share one state. Alloy consensus recover_signer_unchecked uses the
other. The verifier decodes all three FDEs and follows the nonzero state
branch. It checks the slow call arguments, same context reload, non-null
rejoin and common null destination against the fast path in each caller.
The two panic Locations identify the respective vendor paths at 48:18.
All three calls use GOT 0x64df9f0 resolving to the registered std futex
Once::call at 0x5c87d50. The helper saves RCX and reloads the table into RAX
for the +32 call at 0x5c87e44. The +24 FnOnce shim is a separate table entry.
This path gives no evidence of runtime invocation of that shim.

The offline build reuses the prior pair's locked MIT crate probe with
global-context, ThinLTO, checked overflow and tikv-jemallocator 0.6.0.
The 0.31.1 and 0.30.0 builds pin sys 0.11.0 and 0.10.1 respectively.
The probe main's relocation groups connect the ONCE symbol to its table,
Location, helper and CONTEXT. Full symbols are compared within the build
(unstable LLVM suffixes omitted in the log). Each closure has five references
to the same CONTEXT, checked at target placement. The first FFI size edge
resolves via distinct GOT slots to the [C comparison](../RE-002-node115-secp-c-link/README.md)
entries for v0_11 and v0_10_0. Closure hashes are checked against the prior
records. The log uses ELF types 2 for PC32 and 9 for GOTPCREL.

## Comparison and controls

Both shim bodies match 14/18 bytes raw, 28/28 outside the two PLT32 fields
at +12. Zero raw-equal bodies, two qualified. The identical displacements
resolve to different closures by placement. Each table matches 40/40 file
bytes including zero placeholders. Both absolute object references at +24
and +32 are separately checked against target RELATIVE addends. Each ONCE
initial value matches 4/4. Each 24-byte shim FDE matches 17 bytes raw and
16/16 outside the CIE distance and PC32 initial location at +4 and +8.
Both references are resolved and the 24-byte CIE matches. No code is patched.
Each of 36 individual bit flips across the target bodies, two peer closure
substitutions and two CFA operand changes must fail.

This supports the two source families at this interface. It cannot exclude
a local fork or establish exact node patch versions, flags or Cargo graph.
The probe main supplies symbol relationships only. Whole caller, std helper,
native implementation and remaining closure relocation comparisons retain
their previous scope. No new code coverage or gate credit.

## Replay from repository root

Linux AMD64, rustc 1.95.0 (59807616e), Python 3.12.3, capstone 5.0.7,
pyelftools 0.32. Base make doctor and make verify passed. The initial offline
build lacked secp256k1. Populate the pinned cache once if needed. The verifier
runs cargo rustc offline with two jobs, saved objects and a no-op final linker.
No node or probe execution.

    p=research/work-items/RE-002-node115-dep-vendored-crates-secp256k1-proof
    pair=research/work-items/RE-001-node115-secp-global-contexts
    cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$pair/Cargo.toml"
    python3 -B "$p/replay.py" >work/ctxcheck.log
    diff -u "$p/offline.log" work/ctxcheck.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    git diff --cached --check

Full suite and catalogue checks remain with integration.
