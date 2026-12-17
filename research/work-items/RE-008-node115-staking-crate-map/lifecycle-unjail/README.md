# RE-008 #3928 staking · manual unjail after lifecycle writes

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 11aef6348e7efe37a4fdf140e849964fedb59d6a. From repository root run
`bash research/work-items/RE-008-node115-staking-crate-map/lifecycle-unjail/replay.sh`.
The offline log captures tool versions, historical Rust and lock hashes, ELF
FDEs, linked VA excerpts, test counts and seven in-memory corruption checks.
Only independently authored Rust runs. Python Capstone decodes the target.

## Evidence and implementation

Previously a caller had to copy jail membership, retired keys and resolved
exempt signers into JailingState. ValidatorLifecycleState now shares the
manual branch with that projection in src/node115-staking/src/jailing.rs.
The new caller in validator_lifecycle.rs consumes actual profile mutations.

* Registration and profile IP writes call 0x3c35a10 at 0x3c3f046 and
  0x3c3e9f7. Unregister and rotation call 0x3c36ba0 at 0x3c3e77b and
  0x3c3ea49. Both writers use +0x180. Retirement also populates +0x1e8.
  See [registration](../registration-jail/README.md) and
  [retirement](../../RE-010-node115-validator-unregister-source/README.md).
* Arm zero checks +0x1e8 before +0x180. Either historical membership or a
  full retirement record implies that key exists. On a jail hit, the chain
  set from slot 0x64e5be8 passes through 0x451d7f0 and 0x3dbb170 to
  0x3ced0f0. That iterator loads +0xd0 and projects 16+4 signer bytes at
  +0x3c/+0x4c. A hit jumps directly to removal at 0x3c3cee4.
* +0x1a8 wins before +0x1c8. At 0x3c3cdec the latter returns an entry.
  Occupied reads at 0x3f1a400 use tree +0xe4+12*i or wrapped ring
  +0x14+32*i. The [packed deadline](../packed-cooldown/README.md) gets
  binary64 300.0. Strict signed/unsigned/unsigned comparisons allow equality.
  Replacement at 0x3f1a470 returns the old twelve bytes and stores all three
  words from RDX (now). Vacant insertion calls 0x3f19e60 then 0x3f1a610.
  Both converge on 0x39038f0. Neither success deletes the deadline.

## Result

70 staking tests passed including two new sequences in tests/manual_unjail.rs.
Seven focused Python checks also passed via
`python3 -B -m unittest tests.test_node115_staking_jailing tests.test_staking_closure_115`.
Target branches and calls passed 7/7 checks and rejected 7/7 single-byte
mutations. Synthetic valid profiles exercise signer/owner confusion, retirement
precedence, rejection atomicity, one-nanosecond boundaries and idempotence.
The caller assumes admission and a selected chain set. Map allocation and ABI
remain outside this value model. No normalized comparison, two-build claim,
new helper credit or gate requested. Next trace protected self-jail against
other owners and retirement history.
