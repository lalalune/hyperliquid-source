# RE-002 #11390 · Short backtrace symbol filtering

Foundation, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bf6980a01f9f155770d2cff37fc3bebfaf8a51d6. All addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: Two offline runs agree with Python 3.12.3, pyelftools
0.33, GNU ar 2.42 and rustc 1.95.0 (59807616e). From repo root run

    p=research/work-items/RE-002-node115-i11390-a/backtrace-symbol
    python3 -B "$p/compare.py" | cmp - "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log records the parent digest, raw and placed
bodies, branch destinations, FDEs, exception data and four literals.
No execution of the captured binary. The base series passed make
verify and catalogue-check reported stale byte-coverage.json.

Proof of change: Frame callback 0x5c817e0 references table 0x64c2f50
and calls 0x5c6c280. Section 2851 has null drop, size 64 and alignment
8. The two relocated slots give a tail jump at 0x5c82410 and its
destination at 0x5c806c0. The latter was previously a std-census
comparison with outstanding fields. Earlier frame work already covers
its unwind record.

## Implementation and comparison

Reuse the MIT OR Apache-2.0 Rust sysroot object without a new build.
Sections 549 and 460 give 1/5 and 560/608 raw bytes. Placing all
16 fields using S+A-P gives 613/613 with no masks. Offset 173 uses
the merged literal's own address. Applying its section offset again
would misplace the omitted-frame format. The integer formatting slot
serves a usize reference here and has a u64 linked candidate. This
does not distinguish the types by machine code alone.

At 0x5c8085a the first search uses the 26-byte end marker. Success
sets the byte referenced through closure offset 16 and exits before
testing the begin marker. On failure a clear byte leads to the skipped
counter increment at 0x5c80908. With the byte set, the second search
uses the 28-byte begin marker. Success clears the byte and exits.
These are static branch observations. The names of the state and
counter are inferred. Checks reject exchanged markers, changed
lengths, inverted state stores and individual callback byte changes.

## Results and limitations

Controller candidate for placement review is [0x5c806c0,0x5c80920)
and the 40-byte table, subject to overlap. No gate or duplicate credit.
Symbol::name remains 209 versus 211 bytes in the plain object.
The 19-byte string formatter discrepancy remains. The large resolver
and runtime symbol inputs are outside scope. Next resolve the common
Pattern::is_contained_in call at 0x5cac060 from its ThinLTO record.
