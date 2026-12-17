# RE-012 #3927 scalar CLI diagnostics

Node-runtime, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5c03735e278e53d954361ab5686127631f058399. MIT Rust in
src/node115-cli-validators/src/lib.rs. Before, the two predicates returned
false for every error below. Now the Result APIs expose the exact text and
the existing predicates project success. The integrated CLI still has its own
error presentation at this revision.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3 and Rust 1.95.0

    p=research/work-items/RE-012-node115-cli-command-factory/scalar-diagnostics
    python3 "$p/replay.py" | diff - "$p/offline.log"
    cargo test --locked --offline --manifest-path src/node115-cli-validators/Cargo.toml

## Evidence

Change types: non-ui

Test results: tests.log records four passes with checkout prefix redacted.
Two independent locked release builds and rustc -O probes each matched all
8456 outputs byte for byte, with no masks. Only reconstructed Rust runs natively.

Proof of change: offline.log records complete ELF VA FDE bytes and message
slices. See the parent body-*.gnu.objdump files and records.json for decoder
output and vtable xrefs. The jumps at 0x561fcb0 and 0x5620100 land at
0x56544b0 (wei and commission-bps) and 0x56547d0 (disable-delegations).
The empty path loads 0x479018 at 0x56544fa. Invalid digits select 0x47903e.
The overflow branch at 0x56545a0 checks the loaded byte before selecting
0x47905b at 0x5654653. Rust checks each digit before checked arithmetic,
preserving that precedence even for the 256 possible bytes after 19 nines.
An earlier overflow ends parsing. Boolean rejection loads 0x478fe8 at 0x565483d.

Runtime logs: offline.log includes representative rows, output hashes, source
hashes and detected changes to the plus and true comparisons in interpreter
memory. Expected messages come directly from the existing static interpreter
with zero input capacity, synthetic buffers and external helper stubs described
in node-runtime-cli-value-parsers-115. The probe compares success or raw error
text only. Ownership, allocation failures, actual formatter behavior, native ABI,
compiled identity and clap error wrapping remain open. No gate or registration.
Next check how these reasons reach command-specific errors.
