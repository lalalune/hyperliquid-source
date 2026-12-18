# RE-008 · Staking MessagePack rows on node 115

Issue #3928, slice A, bx_wcpz3wf6_agent-2. Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is which row layouts and field orders the staking map
writers use. The first three FDEs were unregistered at 58f0dc0c18.
The proposal FDEs were unregistered at a4b2857bfb. This packet and
the fp-staking shard add only the six comparisons shown below. Static ELF VAs.

## Observations

| Row | Complete .eh_frame range | Calling instruction | Raw equal | Equal outside RELA |
|---|---|---|---|---|
| Withdrawal | 0x27716f0..0x277183c | 0x2240d46 | 296/332 | 296/296 |
| TotalWithdrawal | 0x2771ab0..0x2771bc7 | 0x222d3e2 | 247/279 | 247/247 |
| Stake | 0x276f240..0x276f354 | 0x2256d68 | 244/276 | 244/244 |
| Vote | 0x241cfb0..0x241d123 | 0x222c2e8 | 327/371 | 319/319 |
| Proposal.votes | 0x2d56840..0x2d5691e | 0x241d947 | 218/222 | 218/218 |
| Proposal.quorum | 0x2459170..0x2459201 | 0x241d996 | 135/145 | 133/133 |

PendingWithdrawals (0x2771e90) selects queue at 0x2771f0c and calls
0x2240620 at 0x2771feb. Three paths there call the same Withdrawal
writer (also 0x22410ce and 0x224116f). It passes user at +8 to the
Address serializer and then reads wei at +0. The non-extension path
at 0x2277bc0 uses a 42-byte buffer for 20 input bytes with trim off.
The hex GOT slot 0x64e4d08 resolves to 0x2eabb50.

The user_to_total_withdrawal key at 0x2772006 precedes the call at
0x27720f5 to 0x222d060. Its row writer reads wei at +0 and n at +8.
The second word loads before the second named-key check at 0x2771b63.
By contrast the validator_to_stake key at 0x276fed1 leads via
0x276ffc3 to 0x22569b0 and a row with e and t. Both words are loaded
after their respective key checks, at 0x276f2d4 and 0x276f310.

The Proposal writer at 0x241d7d0 references votes at 0x241d91f.
It passes the map at +48 to 0x2d56840. The ring path scales indices
by 40 at 0x2d568b3..0x2d568cb. The call at 0x2d56910 reaches
0x222bf30. This sequence writer sends the key to 0x2297f40 at
0x222c210 (20 bytes to 42 hex characters, no trim), and calls the
Vote writer at 0x222c2e8. Vote reads choice at +8 and emits yes,
no or abstain for tags 0, 1 or 2. At 0x241d0b9 it reads the unsigned
weight at +0. The independent quorum field helper takes its word by
value from Proposal +80. It conditionally writes the six-byte quorum
key and always encodes the word on the success path.

The verifier follows both Rust forwarding jumps to their exact serde
symbols. It checks that the map's collect_seq relocation leads through
try_for_each to the same Vote symbol and a hex formatter. The target
key and value edges are checked independently. The uncredited sequence
body differs in size (986 bytes locally versus 1,451 on node 115).
The two forwarding jumps and the public quorum wrapper receive no credit.

## Interpretation and limits

Names follow the [field visitors](../RE-008-node115-staking-state-field-visitors/README.md)
and [decoder models](../RE-008-alt-staking-decoders/harness/l/src/lib.rs).
Wei, Address, and usize are wire models. These bytes cannot distinguish
a 64-bit count from every equivalent integer wrapper. No interpretation
of the stake abbreviations, balance rules, authorization or state
transitions is required. The remaining callers, helper bodies, unwind metadata,
original crate graph and full staking identity remain outside this
comparison. Next inspect the CValidatorState row.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0 on Linux x86-64, Python 3.12, pyelftools 0.33
and GNU ar 2.42. Six tests pass, covering the address prefix,
unsigned boundaries, all choices, the quorum field and both map
representations. From the repo root

```sh
p=research/work-items/RE-008-i3928-staking-rows-rmp
CARGO_TARGET_DIR=$PWD/work/a2/target cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [records.json](records.json) preserves the raw differences
for [bodies.bin](bodies.bin), concatenated unlinked Rust sections. Six
relocation-qualified, zero raw-equal, zero unmatched. Only the 42 four-byte
PC32 and PLT32 fields are excluded. The verifier checks the bijection
across the entire packet, callee roles and registered helper digests, every literal and
the two levels of caller edges. No jump tables occur.

Runtime logs: [offline.log](offline.log) includes two agreeing clean
release builds, every destination corruption, opcode flips and the User,
N, E, Choice and Quorum variants. Each rename gives identical instructions
but fails literal comparison. Widening the voter to 32 bytes produces a
233-byte map writer instead of 222. The first 887 compiled bytes remain
unchanged from a4b2857bfb. The locked build uses unmodified serde 1.0.228,
rmp-serde 1.3.0 and rmp 0.8.15, opt-level 3, 16 codegen units, checked
overflow, PIE and LLVM import-instr-limit=45. Some registered helper
witnesses use rmp 0.8.14. The hex helper and ELF extractor are reused
from the [earlier low-VA packet](../RE-008-i3928-staking-rmp-low/README.md).
The L1Map iterator comes from the
[validator packet](../RE-008-i3928-staking-validator-rmp/src/lib.rs).
Its chrono dependency produces the existing bench feature warning.
