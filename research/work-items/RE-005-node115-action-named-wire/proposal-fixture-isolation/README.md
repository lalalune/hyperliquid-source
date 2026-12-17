# RE-005 #3912 Proposal test fixture isolation

Action-wire, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b970c2ca648fd16c8733f29575d4285505383c24. Observed suite blocker.

From root on the base run
`python3 -B -m unittest discover -s tests -p test_audit_i8595_source_license_bom_115.py`.
before.log records the failure on ten interleaved fixture includes. The audit
cannot distinguish these standalone tests from production. Moving nine tests
to proposal_tests.rs under a final cfg(test) module keeps every production
item visible. Only the VoteChoice path changes inside test bodies.
No audit, production logic or fixture edits.

Run `bash research/work-items/RE-005-node115-action-named-wire/proposal-fixture-isolation/check.sh`.
after.log records versions, hashes and results with checkout and temporary
build paths removed. All three audit checks and 15 tests per offline profile
pass. The script replays ../proposal-value-stream/target.log exactly, including
ELF VA [0x241d410,0x241d7c8), raw call bytes, eight wires, 184 stops and
three mutations. See that packet for helper assumptions and disassembly.
The release ELF object lacks all ten fixture paths and longest rows. Adding
each fixture in memory detects its row. This checks markers only. It does
not establish prior leakage, byte equivalence or a gate. No target execution.
Next trace governance tag selection at 0x2bcbbf0.
