# RE-009 #3923 ABCI checkpoint agent_to_user sequence

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 021e918033. Which of four fixed-byte matches serializes
the agent_to_user checkpoint field?

## Evidence

ELF VAs throughout. 0x422ed40 calls 0x3c13960 at 0x422ee82.
The latter references agent_to_user (13 bytes at 0x7bad2a) at
0x3c14afa and calls 0x41c6110 at 0x3c14b09 on the named path.
At 0x3c14b18 it selects r15+0x2060 and calls the whole .text FDE
**[0x4152840,0x4152d36)** at 0x3c14b27.

0x4152857 and 0x415285b load a pointer and count from +8 and +16.
0x415291c adds 28 to the pointer. 0x4152958 and 0x4152b98 step by
48. 0x4152966 backs up 20 from the adjusted pointer to get row+8.
0x4152a11 and 0x4152a28 pass the two references in that order.

| Fixed match | Initial length | First pair | Buffered pair |
| --- | --- | --- | --- |
| 0x21f9730 | 0x25e7940 | 0x2297f40 twice | 0x22962a0 twice |
| 0x2263f50 | 0x25e7940 | 0x2297dd0, 0x2297f40 | 0x2296810, 0x22962a0 |
| 0x4152840 | 0x3d50270 | 0x41d0a90, 0x41cf6c0 | 0x41d38e0, 0x41ce910 |
| 0x415d040 | 0x3d50270 | 0x41cf6c0 twice | 0x41ce910 twice |

[atu.rs](atu.rs) uses one 20-byte hex adapter for both positions.
The [reader model](../RE-001-node115-fam-a-type-drop-glue/harness/l/src/trackers.rs)
suggests distinct Address and User types. Each target pair has
identical 357-byte bodies outside five call operands at offsets 72,
141, 185, 250 and 261. The verifier checks all five destinations
for equality within each pair, including the indirect hex encoder
slot 0x64e4d08. This supports sharing the compiler element symbol
within each pair. The outer writer does not establish the meaning
of the leading word or the exact container and identifier types.

## Reproduce

The harness adapts the [nonce sequence](../RE-009-i3923-abci-nonce-set-sequence/)
and [token probe](../RE-009-i3923-abci-aqav2-token/). Rust 1.95.0
on Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33.
Release opt-level 3, overflow checks, ThinLTO, 16 CGUs, four jobs,
-Csave-temps. serde 1.0.228, rmp 0.8.14, rmp-serde 1.3.0.
Only inlining hints change in the scratch dependency copy. Compound
conversion and sequence element emission inline, while newtype
dispatch stays separate. The fetch step is optional with cached
dependencies. No linked program runs.

```sh
p=research/work-items/RE-009-i3923-abci-agent-user-sequence
objdump -d -Mintel --start-address=0x3c14af3 --stop-address=0x3c14b2c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4152840 --stop-address=0x4152d36 artifacts/node/115/hl-node
python3 -B "$p/rebuild.py" work/agent-user-a --fetch
python3 -B "$p/rebuild.py" work/agent-user-a
python3 -B "$p/rebuild.py" work/agent-user-b
python3 -B "$p/verify_agent.py" work/agent-user-a work/agent-user-b >work/agent-user.log
cmp "$p/offline.log" work/agent-user.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture adds --save to the verifier. From the unregistered
base run `bash "$p/register.sh"` and `make catalogue`.

## Comparison and limits

Two independent builds agree. The complete STT_FUNC in [bodies.bin](bodies.bin)
matches 1,198 of 1,270 bytes raw, 1,190 of 1,190 outside eleven
PLT32, eight GOTPCREL and one PC32 operands of four bytes, addend -4.
All destinations, the placed CIE and FDE and 57 unmodified LSDA bytes
are checked. The overflow Location is 525:17 in the target and 527:17
in the local encode.rs after two preceding inline attributes. Source
paths differ. No vtable operand identified.

A trailing word changes the stride to 56 and breaks 37 fixed bytes.
Moving the leading word between the identifiers changes their offsets
and breaks 46. Both preserve the compiler extent. The verifier tests
one bit per fixed byte and per operand plus both off-by-one extents.

Five direct Rust helpers match outside their relocations. The compiler
element writers are 397 bytes against 357 for each native destination.
The [log](offline.log) and [census](census.json) retain these gaps.
Only the caller-selected outer writer gets credit. Deeper calls,
helper identity, final placement and component identity remain open.
