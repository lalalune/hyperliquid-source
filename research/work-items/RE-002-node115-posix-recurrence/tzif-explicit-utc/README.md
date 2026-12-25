# RE-001 #3906 Foundation | Resolve explicit TZif transitions in UTC

Target Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ec7644253570efd942371c2cc1dbec48d8992ba3 decoded local types but could
not map a timestamp to one. The new TzifTable in
src/node115-base/src/posix_recurrence.rs covers histories without leap
corrections or nonempty POSIX overrides. No new dependencies or lock changes.

## Reproduce

From repository root with work/ present

    python3 -B research/work-items/RE-002-node115-posix-recurrence/tzif-explicit-utc/check.py
    python3 -B research/work-items/RE-002-node115-posix-recurrence/tzif-types/check.py
    cargo test --offline --locked --manifest-path src/node115-base/Cargo.toml --test posix_recurrence

## Evidence

Change types: non-ui
Proof of change: ELF VAs 0x161e730 and 0x161e790 swap the selected word. The narrow path sign extends at 0x161e793. Both read unsigned byte indices. The parser calls 0x1626d20 at 0x161efa2. The constructor rejects indices at or above the type count at 0x1626df4 and requires signed strict increase at 0x1626e03. The lookup at 0x1626890 bypasses correction for empty leap tables. It checks the last timestamp first and reads the final index when there is no override. For earlier times the search uses signed comparison, adds one on equality at 0x1626952 and selects the preceding record. Zero insertion position selects type zero. The selected type has stride 16 at 0x16269ed.
Runtime logs: offline.log records actual bytes, disassembly, compiler and tool versions, source digests, full FDE bounds, raw difference positions and relocation masks. tests.log contains the focused test summary.
Test results: At each optimization level 25,480 invalid files and 378 valid files agreed with vendored Chrono 0.4.38. All 52,146 offset and daylight queries agreed. Ten focused tests passed. Three vendor windows agreed outside registered masks and all 31 operand changes failed. The local type replay also passed 150,016 cases per build.

## Comparison and limits

The independent Rust uses partition_point over validated changes. The
transition-text harness builds an offline reference with the vendor parser
and UTC lookup. Probe both widths, signed extremes, empty tables, all
byte values in each of two index positions, repeated and descending times
and histories of lengths 1 through 128. Query adjacent seconds and exact
times with saturation at i64 endpoints. Counts include duplicates.
No captured execution, new registration, reconstructed byte identity,
error ABI, helper or full gate claim. Next recover leap validation and
checked conversion from Unix to leap-adjusted seconds before lookup.
