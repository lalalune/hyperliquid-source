# RE-010 #3920 HIP-3 unexpected numeric exponent and overflow

DEX registry, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f5820bccfd37701ccb55e4a24e1f69c68c6cc835 plus this change in
src/node115-hip3-disabled-state-codec with its existing lockfile.
Change types: non-ui.

## Reproduce at this revision from repository root

    C=src/node115-hip3-disabled-state-codec
    P=research/work-items/RE-007-hip3-disabled-state-codec-115
    E=$P/json-unit-exponent
    cargo test --offline --locked --manifest-path $C/Cargo.toml
    cargo clippy --offline --locked --manifest-path $C/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $C/src/lib.rs $C/tests/numeric.rs $E/probe.rs
    python3 $P/json-unit-magnitude/replay.py
    python3 $P/json-unit-decimal/replay.py
    python3 $E/replay.py | cmp - $E/offline.txt

## Evidence

Runtime logs: offline.txt preserves ELF VAs, FDE bounds, disassembly,
relative relocation records, source hash, versions and counts. Python
3.12.3 with Capstone 5.0.7 statically reads the pinned ELF. Only independent
rustc 1.95.0 probes execute via the sibling json-unit-value harness.

Proof of change: read_unit_number previously left E/e unread. The new
read_unit_numeric_payload continues from this handoff. Both +0x44 and
+0x191 calls in 0x1d75ea0 and 0x3ef20f0 reach 0x1d76760 and 0x3ef2820
respectively. Fraction overflow at 0x5c52460+0x55 calls 0x5c515f0.
Each exponent FDE spans 648 bytes. At +0x67 the first exponent byte is
consumed before checking it. Missing and invalid digits select codes
5 and 13. At +0xa0 even an overflowing digit advances the cursor.
+0x111 uses CMOVO for signed scale saturation. The subsequent floating
operations divide in chunks of 308 and use the table at 0x945558.
Multiplication reaching infinity selects code 14.

All three +0x251 tail jumps resolve via slot 0x64e1348 to
0x5c525c0..0x5c52667. The XOR/OR condition takes the remaining digit
loop for negative exponents or a zero significand. The result retains
the sign via negative zero at 0x459458. Otherwise code 14 is selected
immediately. These names and the Rust enum are interpretations of
control flow. The probe compares selected codes, float bits and cursor
through the actual reconstructed enum reader. Numeric diagnostics
remain invalid as unit values.

Test results: 26 crate tests, Clippy, formatting and both sibling
replays passed. The rebuilt decimal probe table moved to file offset
0x9c18 and still matches all 2472 bytes. Two identical exponent replays
matched 6800/6800 per direct copy and 2720/2720 via fraction overflow
at both opt levels. Leaving an invalid byte unread, reducing the digit
cutoff and draining on positive overflow broke 30/16/160 cases per
direct copy and 12/8/80 via overflow. No masks or new registration.
Machine code identity, native error objects, cleanup, impossible cursor
panic routes and full acceptance remain open. Next resolve long integer
continuation through 0x64e1340.
