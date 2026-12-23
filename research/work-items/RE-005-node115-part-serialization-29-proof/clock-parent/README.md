# RE-005 #3907 · Lower header through BlockParent selection

Component serialization, Linux x86-64 node #115. The ELF at
`artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision 7f21f18d2f99514a8d8d5c84635931ecb883bada.

## Reproduce

From repository root with Python, Capstone and Rust 1.95.0 on Linux AMD64:

    d=research/work-items/RE-005-node115-part-serialization-29-proof/clock-parent
    bash "$d/run.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Only the independently built crate and offline checks run. offline.txt retains
the raw static output, versions, source hashes and both profiles with the
absolute Cargo build path shortened. The manifest covers this packet only.

## Evidence

Change types: non-ui. Proof of change: the parent packet's Rust prefix ends
before 0x2cdc1ff. The new decode_header_start in
src/node115-bincode-container-codec/src/lib.rs now carries that same slice,
count and owned vector through the clock and selector. This extends the
container crate specifically. Other implementations already cover header
fields (see RE-005-node115-serialization-header-clock).

Linked ELF VAs, no load bias. replay.py decodes eight whole FDE ranges and
prints the relevant caller excerpt and seven complete callees. It checks six
direct edges to FDE starts, rejects six single-bit displacement mutations,
and resolves three relative slots. At 0x26e2c30 mode one charges eight before
0x2935ae0. The latter uses LE here (edx zero), zigzag and signed diagnostics.
Its nine-byte fast path preserves a bad marker with expected code 8. Short
input uses 0x58225c0, consumes the marker and reports 9. Found fields 4 and
12 become 10 and 12. The call at 0x26e2c91 charges four for the fraction
before checking the date. 0x64dfff0 resolves to 0x1628f50. The year bounds
follow from the wrapping add and unsigned comparison at 0x162904b/51.
The Gregorian conversion to wire seconds is an inference checked at both
ends. The rotate predicate agrees with second modulo 60 equal to 59 in
86,400/86,400 cases. The tag-17 template comes from 0x448063.

The same u32 reader at 0x2cd79c0 is called again at 0x2cdc230. Zero reaches
0x2e3c2e0 and one reaches 0x2e3c6c0. Other values select tag 5 with the
11 bytes at 0x60f7f5 and range descriptor at 0x451270. Rust returns before
the variant body and drops the prefix on error.

## Results and limitations

Test results: 18/18 passed per profile, including four new tests in
tests/header_start.rs. The 19 cuts by 18 limits exercise 342 combinations
after a one-word vector, including nonminimal signed seconds and parent,
partial payloads, retained suffix and limit priority. Also checked 18
malformed signed inputs, ten time boundaries and a maximal invalid parent.
Runtime logs: offline.txt. No captured execution. Base make verify passed.
Base catalogue-check failed at tools/byte_progress.py:498 on overlapping
target windows before this change.

No compiled comparison, masks, new registrations or gate claim. This API
returns validated wire fields. Packed dates, ABI, formatting internals,
allocation failure, unwinding and parent payloads remain outside this check.
Next trace the tag-zero continuation at 0x2e3c2e0 with the inherited budget.
