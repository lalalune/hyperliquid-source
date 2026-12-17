# RE-008 · StakingLink, RetiredSigner, CValidatorProfile and EpochDelegation writers on node 115

Issue #3928, staking slice A, bx_wcpz3wf6_agent-2. At base 5138039666
the original four FDEs were unregistered. The fifth, EpochDelegation, was
unregistered at 567c960944. This packet adds the independent Rust harness
and unlinked comparisons for all five to fp-staking.json.
Linux x86-64 artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Static only.

## Observations

| Writer | Complete .eh_frame range | Call site | Raw bytes equal | Equal outside RELA |
|---|---|---|---:|---:|
| StakingLink | 0x25d96a0..0x25d980b | 0x2212442 | 313/363 | 311/311 |
| RetiredSigner | 0x2c7b0b0..0x2c7b1df | 0x221f0c2 | 267/303 | 267/267 |
| CValidatorProfile signer | 0x282fc30..0x282fc9b | 0x2770374 | 91/107 | 91/91 |
| CValidatorProfile | 0x2770170..0x27703e6 | 0x2266cf2 | 547/630 | 546/546 |
| EpochDelegation | 0x2c78880..0x2c789d9 | 0x225e3e8 | 301/345 | 301/301 |

At 0x25d96be the tag selects Requested (0), TradingUser (1) or
StakingUser (2). The first two supply staking_user, the third trading_user.
All pass the payload at +1 as Address. For RetiredSigner, 0x2c7b0ce
selects a map or array of two entries by serializer byte +11. The validator
at +8 is rendered using 42 bytes of scratch, 20 input bytes and trim=false.
The unsigned last_epoch_round at +0 follows it on the wire. The record
name RetiredSigner is inferred from the field pair in
[the state field visitors](../RE-008-node115-staking-state-field-visitors/README.md).

The six-field profile writes node_ip as an Ip variant with an IPv4
payload at +56. Its call at 0x277024e reaches the Ipv4Addr serializer
at 0x25bd680. The verifier checks the full symbol in the original wave 3
census because the registry label is truncated. Two strings follow (name
and description), then delegations_disabled at +80, commission_bps at
+48 and signer at +60. The call at 0x2770374 reaches the 107-byte
helper. It optionally writes the signer key and tail-jumps to the same
Address newtype writer as StakingLink. The inferred profile name follows
the matching six keys in the state field visitors.

A non-inlined Rust forwarding function for serialize_bool preserves the
observed call boundary at 0x277031b. The PIE relocation model makes this a
direct call to the boolean encoder, as observed. The forwarding function
has no separate credit. Both earlier sections remain byte-identical to
the initial build. Rebuilding the profile with a public signer helper
instead of the internal form can change the return sequence.

The two-field ValidatorState writer calls 0x225e030 at 0x2c79a39.
Inside this sequence encoder the call at 0x225e3e8 writes the value of
a delegator row. The three key LEAs in the callee reference c at
0x60d2b9, m at 0x60c47e and e at 0x60c981. The corresponding unsigned
loads at 0x2c78918, 0x2c78958 and 0x2c78995 read offsets 0, 8 and 16.
The EpochDelegation visitor aliases support the field names current,
lazy_min and lazy_epoch_round. Amount and Round are serialization
models, with no inference about units or validation. The named and
compact fixtures distinguish all three slots and exercise u64::MAX.

## Evidence

Change types: non-ui

Test results: On Linux x86-64 with Rust 1.95.0, all four wire tests passed.
Two clean builds agreed. See [offline.log](offline.log) for command output.
Python 3.12.3, pyelftools 0.33 and GNU ar 2.42 were used.

Proof of change: [records.json](records.json) stores raw differences and
every relocation from [bodies.bin](bodies.bin), the untouched Rust sections.
All five FDEs qualify, zero raw-equal and zero unmatched. Only the 58 four-byte
PC32, PLT32 and GOTPCREL fields are excluded, with no instruction changes.
The checker reads every literal from the object, enforces one destination
per symbol and vice versa, and verifies the registered helper roles and
body digests. The hex GOT slot 0x64e4d08 has a single R_X86_64_RELATIVE
to 0x2eabb50. No jump tables occur in these bodies.

Runtime logs: [offline.log](offline.log) includes the same-size requested,
Signer, node_IP and C controls. Each preserves the complete code but fails the
literal comparison. A plain u64 instead of a derived Round yields 306 bytes.
Every displacement mutation and all five opcode flips fail. Run from repo root

```sh
p=research/work-items/RE-008-i3928-staking-rmp-low
CARGO_TARGET_DIR=$PWD/work/3928a/target cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The harness uses serde 1.0.228, rmp-serde 1.3.0 and rmp 0.8.15
from the repository, release opt-level 3, 16 codegen units, checked
overflow, relocation-model=pie and LLVM import-instr-limit=45 to control inlining. These are
reproduction choices. Some existing rmp helper witnesses use 0.8.14.
The local hex crate models only the observed untrimmed call. The wire
tests exercise the Rust reconstruction. No original crate graph, callee
body equivalence, CFI, wider data layout or lifecycle equivalence is
claimed. Identity stays open. Next check the validator state writer at
0x2c79870 and its map iteration call.
