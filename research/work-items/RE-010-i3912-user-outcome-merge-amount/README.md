# RE-010 · #3912 · Absent UserOutcome merge amounts

The sole target is Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `30a7c5c024630954353c167e2dde31b94e477030`. All addresses are ELF VAs.

## Which bytes get signed when the amount is absent?

The [handler study](../RE-010-node115-user-outcome/README.md) found
the absence check at 0x283b6d7. The [wire corpus](../RE-005-node115-validator-wire/README.md)
had only present strings for the two merge arms. The serializer preserves
the second field in both modes. Its value is MessagePack nil (c0).
An empty string instead ends in a0 and changes both signing digests.

The 0x2bce570 dispatcher sends action 79 to 0x28fbc00. The relative
jump table at 0x5fd23c selects the following paths. The offset is measured
from the child record, after the outer action word.

| Child | Entry | Amount call | Helper | Offset |
| --- | --- | --- | --- | --- |
| splitOutcome | 0x28fbc4b | 0x28fc263 | 0x25c7120 | 8 |
| mergeOutcome | 0x28fbed0 | 0x28fc350 | 0x25c6960 | 8 |
| mergeQuestion | 0x28fbd2a | 0x28fc08e | 0x25c6960 | 8 |
| negateOutcome | 0x28fbdfd | 0x28fc421 | 0x25c7120 | 0 |

At 0x25c6976 the comparison subtracts the first header word from zero.
Signed overflow selects the store of internal tag 14 at 0x25c697b for
the unique word 2^63. The other branch calls 0x2507200 at 0x25c699f.
For the absent path, changing the unused pointer and length together
from zero to a heap address and u64::MAX leaves all wires and
digests unchanged.

## Evidence

Change types: non-ui

Proof of change: `src/action-wire/src/user/nested.rs` now represents
MergeOutcome and MergeQuestion amounts as Option<&str>. Existing callers
wrap present strings in Some. The original Option reader and writer
consume and emit an explicit nil for None. Split and negate still require
a string. The implementation uses the same canonical named representation
for signing in both input modes.

Test results: [verify.py](verify.py) extends the existing static signing
model. It checks both serializer data flags, four IDs (0, 127, 128 and
u64::MAX), both variants, absent, empty, zero and UTF-8 strings. The
[32 vectors](merge.tsv) contain compact bytes, named bytes and direct
and multisig digests. Eight extra dead-word controls bring the total
to 160 serializer paths and 80 signing preimages. The model checks the
named bytes, address prefix where applicable, nonce and absent vault
before the recovery boundary. The original 170 validator records remain
unchanged. The Rust test checks both wire forms, digest paths, signed
body normalization, truncations, malformed headers, extra bytes, false
in place of nil and nil on both required-string variants.

Runtime logs: [Offline verification](validation.txt) includes the FDE
extents and hashes, tool versions, source hashes and Rust test output.
Only reconstructed code and the static instruction model ran. No node
execution, live signatures or keys. These results establish wire and
preimage behavior. They do not establish numeric validity, native parser
acceptance, identity of either dispatcher or a new compiled byte window.

```sh
d=research/work-items/RE-010-i3912-user-outcome-merge-amount
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml --test validator_wire
```
