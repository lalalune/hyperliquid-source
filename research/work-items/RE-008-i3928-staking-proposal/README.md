# RE-008 · Staking Proposal MessagePack writer

Issue #3928, slice A, bx_wcpz3wf6_agent-2. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At 5178eaa961 the votes and quorum helpers were registered but
their enclosing writer was open. This packet and fp-staking add one
complete FDE, 0x241d7d0..0x241da13. All addresses are ELF VAs.

## Observations

The [proposals field](../RE-009-i3923-abci-relocations-wave2-115/README.md)
calls 0x21fbc60 at 0x2ce9f59. The call at 0x21fbf64 then reaches the
seven-field writer. Named mode writes title and description keys before
the two strings. The end timestamp at +88 uses the Time newtype at
0x226f130, checked via the [user row verifier](../RE-008-i3928-staking-user-times/verify.py).
The other four calls have independently compiled counterparts in
this build. None gets additional coverage.

| Call | Field | Offset | Destination | Bytes |
|---|---|---:|---|---:|
| 0x241d947 | votes | 48 | 0x2d56840 | 222 |
| 0x241d981 | proposer | 100 | 0x24a57d0 | 114 |
| 0x241d996 | quorum | 80 | 0x2459170 | 145 |
| 0x241d9ab | category | 120 | 0x245b570 | 247 |

The votes map uses the [Vote sequence](../RE-008-i3928-staking-rows-rmp/README.md)
and proposer uses untrimmed 20-byte hex. At 0x241d98c the writer loads
the quorum word into rdx. Reusing the external VoteWeight type yielded
LEA there, one difference at +0x1bd. A local derived newtype allows
the private helper to take the word by value in machine code.

At 0x245b5a3 the category helper selects a signed offset from 0x5ed154
by the low byte. The four targets relative to 0x245b570 are 67, 189,
128 and 147. They encode accelerated, constitutional, ecosystem and
electoral in that order. This differs from declaration order in the
[decoder model](../RE-008-alt-staking-decoders/harness/l/src/lib.rs).
It establishes the writer's dispatch only. The verifier derives each
offset from the object table relocation addend minus its table slot
offset and checks each target and referenced string.

## Evidence

Change types: non-ui

Test results: Linux x86-64 rustc 1.95.0, GNU ar 2.42, Python 3.12,
pyelftools 0.33. The compact wire test covers all four labels and field
order including an empty vote sequence and a two-byte unsigned quorum.
From the repository root run

```sh
p=research/work-items/RE-008-i3928-staking-proposal
CARGO_TARGET_DIR=$PWD/work/a3/target cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [records.json](records.json) preserves raw differences
for [bodies.bin](bodies.bin), the untouched Rust Proposal section.
512/579 raw bytes and 499/499 non-relocation bytes match. One qualified
window, zero raw-equal and zero unmatched. Only 20 four-byte PC32 and
PLT32 fields are excluded. The verifier checks a bijection across the
writer and four helper sections including the proposer's hex GOT slot.
There is no table in the main FDE.

Runtime logs: [offline.log](offline.log) includes two agreeing clean
release builds, opcode and displacement corruptions, renamed Title with
identical code, the external weight variant and the reversed table.
The locked build uses serde 1.0.228, rmp-serde 1.3.0, rmp 0.8.15 and
chrono 0.4.38 with opt-level 3, 16 codegen units, checked overflow,
PIE and LLVM import-instr-limit=45. The chrono bench warning remains.
Some helper witnesses use rmp 0.8.14. The source models serialization.
The original crate graph, outer sequence, full transitive callees,
unwind metadata and staking identity remain open. Next compare the
second Proposal path called at 0x21fc01b.
