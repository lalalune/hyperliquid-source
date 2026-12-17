# RE-001 #3906 Foundation clock writer

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5c03735e278e53d954361ab5686127631f058399. MIT independent Rust.
The parent successful renderer excludes raw words and writer failure.
This standalone no_std library supplies those paths without widening Time::new.
No dependencies beyond core or Cargo graph changes.

## Evidence

Change types: non-ui

Test results: Run from the repository root on Linux with rustc 1.95.0,
GNU binutils and Python 3. Run `mkdir -p work` then
`python3 research/work-items/RE-012-date-time-display-115/clock-writer/replay.py`.
The script records exact flags, builds two identical objects, tests only new Rust
and checks static bytes. Baseline make doctor, make verify and make catalogue-check
ran with imports and catalogue passing. Ghidra unavailable.

Proof of change: The complete ELF VA FDE [0x162a760,0x162a996) called via
adapter tail 0x156d832 (slot 0x64e1160, parent records) compares 538/566 raw,
one normalized-only body. Only seven ET_REL disp32 operands listed in offline.log
are masked. Three templates match all 30 bytes and the four GOT references
resolve through two RELATIVE slots to unsigned display and fmt::write.
The byte compare at 0x162a7b6 precedes every writer call. Eight indirect
character calls through offset 32 propagate errors before further output.
The subtraction at 0x162a796 removes one billion at most once. Even
2,000,000,000 thus produces a four-digit millisecond field. These are raw
formatter observations with no claim such representations are constructed.
The two-level writer reference models the observed writer pair.

Runtime logs: [Offline comparison and checks](offline.log) retain both bodies,
1,193,047 hour quotient checks, six all-prefix failure sweeps, truncation
and mutation controls. No capture execution. Sink counts are for the test
writer, which splits strings into characters. Concrete vtables, caller
invariants, panic ABI and integrated identity remain open. Existing
vendored Chrono window node115-thinlto-162a760 overlaps completely.
No new registration or gate requested. Next check packed date failures
and the separator against the adapter.
