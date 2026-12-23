# RE-001 #3906 Foundation | Select the TZif data block and isolate the footer

Target Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 563b362119f7093ed0d150ef539a24472a53dd32 required an externally located
suffix and a supplied extension flag. TzifBlock in src/node115-base/src/posix_recurrence.rs
now borrows the seven selected fields from a complete file and routes the
suffix to the existing parser. The Rust implementation has no new dependencies
or lockfile changes.

## Reproduce

At repository root with work/ present

    python3 -B research/work-items/RE-002-node115-posix-recurrence/tzif-block/check.py
    python3 -B research/work-items/RE-002-node115-posix-recurrence/tzif-footer/check.py
    cargo test --offline --locked --manifest-path src/node115-base/Cargo.toml --test posix_recurrence

The shared transition-text/check.py builds temporary source probes at two
optimization levels. The adapter includes the vendored Chrono 0.4.38 parser
inside a module to expose State before record interpretation. Compare exact
slice contents, version byte, width and optional suffix. For four count sets
and all nine version pairs, check every prefix, each possible byte at each
header position and an extra trailing byte. The narrow cases repeat across
the unused second tag. Counts refer to comparisons, including duplicates.
The synthetic tables exercise layout and need not encode valid zone histories.
No file lookup, host timezone or captured runtime.

## Evidence

Change types: non-ui
Proof of change: ELF VA 0x161e36f passes first=1 to 0x161de30. A zero tag requires exhaustion at 0x161e3ff. Otherwise 0x161e3ae repeats with first=0. The tag saved at 0x161e430 selects extensions at 0x161ed8d. The independent second header can differ from the first. At 0x161de8e the magic immediate spells TZif in little-endian order. The six counts are big-endian, with two inline swaps and four calls to 0x161f180. Type and name counts must be nonzero. Each indicator count must be zero or the type count. From 0x161e07b the time shift is 3 XOR first. Successive size deductions cover times, indices, six-byte types, names, leaps with four correction bytes, standard indicators and UT indicators.
Runtime logs: offline.log retains tools, source hashes, instruction bytes, FDE bounds, raw differing offsets, registered operand masks and corruption results. tests.log retains the focused test summary.
Test results: Eight tests passed. At each optimization level all 685,347 framing comparisons agreed, comprising 452,541 rejected layouts, 46,440 narrow and 186,366 wide selections. All three existing vendor FDE comparisons matched outside the registered relocation fields. All 42 instruction changes rejected. The footer replay again matched 40,106 cases per build.

## Results and limitations

The initial temporary probe failed to resolve the nested parser imports.
Moving the adapter imports to its parent fixed the build without changing
vendored source. Structural selection deliberately leaves record semantics,
error ABI and transition lookup open. The FDE comparisons concern vendor
objects, with no new Rust byte identity, registry or gate claim. Next decode
six-byte type records and validate the abbreviation pool and DST flags.
