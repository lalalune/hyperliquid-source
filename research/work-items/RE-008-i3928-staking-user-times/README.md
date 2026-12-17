# RE-008 · Staking delegation and user state MessagePack rows

Issue #3928, slice A, bx_wcpz3wf6_agent-2. Linux x86-64 node #115
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Both FDEs were unregistered at 5178eaa961. This packet and fp-staking
test which row fields can be omitted. Static ELF VAs only.

## Observations

| Rust entry | Complete FDE | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| delegation | 0x2c791d0..0x2c7931c | 296/332 | 296/296 |
| user | 0x2c7a9d0..0x2c7ab2a | 310/346 | 310/310 |

From CStaking at 0x2cea160, the call at 0x2cea377 reaches
[Delegations](../RE-009-i3923-abci-rmp-serde-wave10/README.md)
at 0x2ce7870. The user_to_delegations path calls 0x220da70 at
0x2ce79fd and 0x224ee80 at 0x220e1cb. The row call at 0x224f238
writes two fields. The t key precedes Time at +8 (0x2c79266)
and w precedes the unsigned word at +0 (0x2c792b0). Even zero
is serialized here.

The other path calls the [user_states field](../RE-009-i3923-abci-relocations-wave2-115/README.md)
at 0x2cea50a, then 0x223ae10 at 0x2ce8cc9 and the row at
0x223b192. At 0x2c7a9f1..0x2c7aa05 the length is the sum of
two presence bits. A nonzero word at +0 selects b at 0x2c7aa4b.
A nonzero 32-bit date word at +8 selects l at 0x2c7aa89.
At 0x2c7aaae the writer passes the timestamp at +8.
Both rows use the Time newtype at 0x226f130. Its call at
0x226f171 reaches the date, T, time formatter at 0x227e960.

## Interpretation and limits

UserDelegation follows the [24-byte staking record](../../../src/node115-staking/src/delegation.rs).
The three opaque decoder words in the earlier
[decoder harness](../RE-008-alt-staking-decoders/harness/l/src/lib.rs)
do not establish the wire schema. UserState, Wei and Option of Time
are serialization models. The field abbreviations alone do not prove
units, deadlines or mutation rules. Next compare the two nested map
sequences. No credit for callers, helpers, CFI, wider data or identity.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, GNU ar 2.42, Python 3.12,
pyelftools 0.33. Both wire tests passed, including all four omission
combinations, leap day, 128 and u64::MAX. Two clean release builds agreed.
From the repository root run

```sh
p=research/work-items/RE-008-i3928-staking-user-times
CARGO_TARGET_DIR=$PWD/work/a3/target cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [records.json](records.json) preserves raw differences
for [bodies.bin](bodies.bin), untouched Rust sections. Two qualified,
zero raw-equal and zero unmatched. Only 18 four-byte PC32 and PLT32
fields are excluded. The verifier checks the symbol bijection across
both rows, each literal, helper roles and digests, date and time GOT
entries, and caller edges. There are no jump tables.

Runtime logs: [offline.log](offline.log) includes the T and L variants
with identical instructions and rejected literals, each destination
mutation and opcode flips. The [low VA packet](../RE-008-i3928-staking-rmp-low/verify.py)
supplies the ELF extractor and release flags. The locked build uses
serde 1.0.228, chrono 0.4.38, rmp-serde 1.3.0 and rmp 0.8.15,
opt-level 3, 16 codegen units, checked overflow, PIE and LLVM
import-instr-limit=45. The chrono bench feature warning remains.
Registered rmp helper witnesses use 0.8.14. These are reproduction
choices and do not establish the original crate graph.
