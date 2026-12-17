# RE-001 #3906 Foundation ordinal timestamps

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
working revision 032dcdc728070efc9ea050cee973f3eaa17ff1e7.

## Evidence

Change types: non-ui

Proof of change: The parsed-stamp harness previously inserted Chrono as
the date resolver. Independent MIT src/node115-date-time-display/src/ordinal_stamp.rs
supplies both passes for full year, ordinal and optional month. Chrono
0.4.38 is now only the expected result for these inputs.

Runtime logs: [offline.log](offline.log) includes complete ELF VA FDE
disassembly, raw bytes, source and lock hashes, tools and test counts.
The two relocated calls at 0x1627e7c and 0x1628377 reach
[0x1627430,0x1627af5), catalogue node115-ovf-vendor-1627430
(1695/1733 raw equal, 1685/1685 outside relocations). At 0x1627804
the ordinal tag and value are at +96/+100. Year and ordinal bounds
precede year modulo 400 indexing at 0x46be3b. Mask 0x1ff8 and limit
0x16e1 reject day 366 with the common bit set. At 0x16279c9 the call
to [0x1627b00,0x1627bdb) indexes 0x46b995 with twice ordinal plus
the common bit and compares the decoded month with +68 when +64 is set.
I infer conflict even for an impossible month when day is absent.

## Reproduce

Test results: From repository root with work/ present run
`python3 research/work-items/RE-012-date-time-display-115/ordinal-stamp/replay.py`.
The sibling epoch-fallback replay builds locked offline Chrono and local
Rust only, rustc 1.95.0 edition 2024 -O -C overflow-checks=yes.
Two identical objects. The initial prior-days minus one formula gave
2147491867 instead of 2147491866 on -262143 day 1. Subtracting two
before Euclidean reduction agrees with the flag bytes. All 2,011,899
cases passed including days 1/365/366 in every supported year,
a complete Gregorian cycle with matching and contradictory months,
missing fields and epoch repair. Midpoint flips fail body/table hashes.

No masking, new byte registration or gate requested. Logical inputs
only. Week fields, split years, other predicate bodies and whole binary
identity remain open. Next resolve month/day priority over ordinal.
