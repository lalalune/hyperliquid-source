# RE-005 · Action-wire MultiSig prechecks

The sole target is Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Question

Which signatures count towards the threshold, and which failed check
takes precedence? The [signing packet](../RE-005-node115-action-signing/README.md)
identified the two digest routes. Following references to the inner route
via slot 0x64e8120 gives calls at 0x4d913b2 and 0x4d91a92. The second is
on the [item preparation path](../RE-017-abci-item-prep-115/README.md).
The Rust implementation in [multi_sig.rs](../../../src/action-wire/src/user/named/multi_sig.rs)
takes the recovered outer signer and state lookups explicitly.
`NamedAction::verify_multi_sig` first recovers that address from the outer
SendMultiSig digest. `check_multi_sig_payload` is for an already authenticated
outer signer only.

## Reconstructed order

| Check in 0x4d90ee0 and 0x4d915c0 | Failure |
| --- | --- |
| Inner tag must differ from MultiSig (0xba) | 0x121 |
| Recovered outer signer equals all 20 bytes at wrapper +0x34 | 0x12b |
| Action class at 0x79dd60 satisfies class & 6 == 2 | 0x121 |
| Account at wrapper +0x20 has a MultiSig record | 0x123 |
| Outer signer belongs to the L1 user set | 0x12c |
| Class 3 resolves the outer signer through 0x55fedb0 or 0x55feb90. Class 2 keeps it | 0x5b on the tested miss |
| Resulting outer key is authorized | 0x12b |
| Signature count at +0x10 is at most 10 | 0x158 |
| Each 72-byte row reaches payload recovery at 0x36c3180 | Propagate the first inner error |
| Recovered inner address is in the authorized set | 0x12d |
| Distinct recovered inner addresses meet the u64 threshold at account +0x18 | 0x125 |

Success sets 0x1a2 and writes the 20-byte MultiSig user at output +2.
The outer key is checked separately and adds no vote. Address duplicates
are accepted and counted once. The loop checks all signatures even after
a quorum. The oversized branch returned the wrapper pointer at output +8.
An initial length interpretation failed the probe. The pointer is opaque
and is omitted from the safe Rust error.

## Measurements

The Python instruction model in [probes.py](probes.py) reads the complete
FDEs 0x4d90ee0..0x4d915b7 and 0x4d915c0..0x4d91c97. It supplies synthetic
state to the observed lookups. The respective chain, account tree, L1
user set and alias map offsets are 0xb9a, 0x4018, 0x978, 0x3b80 and
0x170a, 0x4b88, 0x14e8, 0x46f0. The account tree holds a single record,
the authorized tree has one leaf with ten sorted addresses, and the
outer user and alias tables use empty or singleton cases. The model
follows the set insertion routines at 0x51d3200 and 0x4c39500. It supplies
memcmp, memory operations, allocation and Keccak through Python. It
substitutes deterministic identities at 0x1536a90. No captured executable,
private key or chain interaction is used.

[cases.tsv](cases.tsv) has 203 rows. Both callers must produce the same
tags, call counts and digests. The first 92 rows test selection with
zero signatures, threshold one, and native word zero for index 20. Only
Noop and UsdSend enter recovery in this corpus. Each key byte i selects
the last 20 bytes of Keccak-256 of 64 bytes of i. Key zero forces recovery
failure. The Rust curve fixture checks the compact scalar order. Flags
1, 2 and 4 remove the account, L1 membership and alias respectively.
8 changes the outer key to 11. 16 resolves it to 11. 32, 64, 128 and
256 supply vault, expiry, different chain and different nonce. Flip
-1 leaves the signer intact. Other values perturb one of its 20 bytes.
Zero threshold here is a synthetic policy input, with no inference
about which policies can be registered.

## Class selector comparison

[selector.py](selector.py) compiles the active action-admission-binding
library and matches its 92 classification constants over the existing
independent native Action layout. It verifies the edge through 0x64e7860,
the complete FDE at 0x36c2030..0x36c204e and all 92 class bytes separately.
[selector.hex](selector.hex) contains the unmodified object body.
[selector.json](selector.json) includes both tables, the target body,
differences and object relocation. One R_X86_64_PC32 at offset 21, width
four, addend −4 targets 0x79dd60. All 26 unmasked bytes match. Both
optimized Rust 1.95.0 builds with overflow checks produce the same object
and reject 30 code or relocation-field mutations and 92 data mutations.
The class binding is shared with other consumers and registered once
under action-wire. This single normalized comparison increased the
first-party count from 4,627 to 4,628. Verification failed with
`AssertionError: 4628 != 4627` until both first-party count assertions
in `tests/test_first_party_byte_census_115.py` included the new entry.

## Evidence

Change types: non-ui

Proof of change: [Rust tests](../../../src/action-wire/tests/multi_sig.rs)
replay each row and compare the signed bytes and recovered addresses at
the two boundaries. They check both complete tagged maps from the named
wire packet for index 52, every truncated prefix, the distinct outer and
inner digests, an invalid recovery byte and an invalid final signer.

Test results: [Offline log](validation.txt) records the two caller probes,
selector comparison and locked tests. Reproduce from the repository root.

```sh
d=research/work-items/RE-005-node115-action-multisig
python3 -B "$d/probes.py"
python3 -B "$d/selector.py"
cargo test --locked --offline --manifest-path src/action-wire/Cargo.toml --test multi_sig
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [Validation output](validation.txt) is from offline tests.
Live state, policy registration, the separate caller at 0x2d3d9f5,
container implementations, full caller bytes and linked identity remain
outside this comparison. No component gate is changed.
