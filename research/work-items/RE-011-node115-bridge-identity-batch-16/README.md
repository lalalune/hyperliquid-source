# RE-011 · #3917 · VoteEthFinalizedWithdrawal state step

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the state step at `0x44d7b10..0x44d7f07` from the
[bridge closure inventory](../RE-011-node115-bridge-closure/) be rebuilt
from Rust, together with the map lookups it calls?

## Direct observations

The step loads the 88-byte action at RDX, rejects an amount outside the
limit with word 0x154, and resolves the signer through GOT slot
0x64e6478. It looks up owner +0x80 by address and nonce, then the inner
map by destination and amount. A miss at either level returns word 0x94.
The vote at 0x3f0eb10 works on owner +0xb8. Without a decision nothing
else changes. With one, the step uses the key and hash the vote returned
to remove from owner +0x80 and +0xb8, and to insert the time at +0x1a0.

Both maps have a flat and a tree form. The four lookups compare the 20
address bytes with memcmp before the 64-bit word.

## Reconstruction

[vote_finalized_withdrawal](../../../src/bridge/src/finalize_vote.rs)
holds the logic. [Seven tests](../../../src/bridge/tests/finalize_vote.rs)
check the gate order, each request field, and the undecided and decided
paths. The [probe](probe.rs) supplies storage layout and call boundaries.

| VA | Function | Bytes | Result |
| --- | --- | ---: | --- |
| 0x44d7b10 | state step | 1015 | 963/963 outside 13 RELA fields, 966 raw equal |
| 0x35be450 | tree lookup, key map | 272 | raw equal |
| 0x35be980 | tree lookup, terms map | 272 | raw equal |
| 0x455a430 | flat lookup, key map | 739 | raw equal |
| 0x45541a0 | flat lookup, terms map | 812 | raw equal |

[Verification](verify.py) rebuilds the probe and rejects 13 omitted
masks, 24 shifted slots and 79 instruction changes. The lookups contain
no relocation except memcmp. Its slot is found by symbol name in the
dynamic relocations, and each field is computed from that slot and the
function's own start. The instance for each address is the symbol that
the parent's matching call field names.

## Limits

- The parent's 13 destinations were read from the target, not predicted.
  Its 49 unequal bytes stay open, so its window is relocation qualified.
- `-import-instr-limit=40` stands in for the ThinLTO import decisions of
  the full program. Limits 25, 30 and 100 did not match. It is not a
  claim about the original build flags.
- The lookups are generic standard library code. The same code shape
  occurs elsewhere in the target. Only the four instances called here
  are claimed.
- The error type, the voter type, the map enum and the tables behind the
  external calls are opaque models. Only their size, tag and alignment
  are constrained. The extra map users in the probe exist to keep
  generic code in separate codegen units.
- The external callees, the original type names and the rest of the
  bridge denominator are outside this result. No gate changes.

## Offline replay

Rust 1.95.0. The node and the probe are never executed.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-16
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
```
