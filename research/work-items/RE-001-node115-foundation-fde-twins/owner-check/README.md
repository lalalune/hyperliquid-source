# RE-001 #3906 · Recheck five formatter owners

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The historical comparisons in windows.json and windows-dependency.json
remain unchanged. At c873099191, treating a replacement as an overlap and
requiring identical dependency attribution across unlike literals each
caused a replay failure.

The 44-byte function at 0x564d360 reads lengths at 0x458700 and four
RELATIVE pointers starting at 0x64ab968. They select Local, Sandbox,
Testnet and Mainnet. The older std comparison at 0x15e9450 instead reads
lengths 8, 16, 17 and 15. See RE-015-node115-chain-debug-564d360 for
the independent Rust build. The owner check requires the exact new ID,
interval, source and target hash. It rejects additional windows starting
inside the FDE and any earlier window extending into it.

Four 25-byte functions pass the five bytes at 0x94518f (`usize`) to the
indirect formatter. The shared compiler body also matches 0x4592ab0
outside the displacement, but that invocation passes `Error` at 0x7d9d2f.
The reviewed serde_core and rust-core labels stay distinct. The tests
decode the signed displacement and size for each site and read the
actual string. The original source comparisons and mutation controls
still run for the four visitors.

Reproduce with the #115 index available from `make fde-index` and
`python3 -B tools/run_tests.py --only test_foundation_fde_twins_115.py`.
The log records the original and revised outcomes and static operand
observations. No binary execution, additional registrations or gate changes.
