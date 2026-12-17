# RE-011 · #3917 · Validator set finalization vote step

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the state step at `0x44d7f10..0x44d83e2` from the
[bridge closure inventory](../RE-011-node115-bridge-closure/) be rebuilt
from Rust?

## Direct observations

The step consumes a 32-byte set at RDX, a 24-byte map followed by an
epoch. It resolves the signer in the active epoch (history +0x58), then
checks the set, then fetches the recorded set of the same epoch. The map
comparison at 0x392b930 runs before the epoch comparison. A difference
returns word 0x37.

An epoch at or below the active one returns success without a vote. A
later epoch votes through 0x3f0e920 on owner +0x128. Only a decision
forces the lazy static at 0x64f01c0, stores the new epoch at history
+0x58 and calls 0x368a570 on owner +0xf0. The unwind paths release
whichever sets are live.

## Reconstruction

[vote_finalized_validator_set](../../../src/bridge/src/finalize_set.rs)
holds the step and
[epoch_set](../../../src/bridge/src/finalize_set/epoch_set.rs) the set
type with its two checks. [Seven tests](../../../src/bridge/tests/finalize_set.rs)
cover the order of the failures, both comparisons, and the undecided and
decided paths. The [probe](probe.rs) supplies layout and call boundaries.

| VA | Bytes | Outside 25 RELA fields | Raw equal |
| --- | ---: | ---: | ---: |
| 0x44d7f10 | 1234 | 1134/1134 | 1140 |

Three source details fix the stack layout. The payload is destructured
from its wrapper, the two checks are separate functions in another
module, and the generic instance is compiled without a wrapper.

[Verification](verify.py) checks every call opcode, GOT slot, callee
boundary and both source locations, and that the lazy state follows its
value. It rejects 25 omitted masks and 28 instruction changes.

## Limits

- All destinations were read from the target, not predicted. The 94
  unequal bytes stay open, so the window is relocation qualified.
- `-import-instr-limit=70` stands in for the ThinLTO import decisions of
  the full program. Limits 70 and 100 match, 30 and 40 do not.
  [Batch 16](../RE-011-node115-bridge-identity-batch-16/) uses 40 and also
  matched at 70. This is not a claim about the original build flags.
- The error, voter and map types are opaque models constrained by size,
  tag and alignment. What the lazy static holds is unknown. Its 24-byte
  size follows from the position of its state word.
- The fifth argument of 0x368a570 is modelled as an absent optional
  count, because only its tag word is set. The callee was not rebuilt.
- The callees, original type names and the rest of the bridge denominator
  are outside this result. No gate changes.

## Offline replay

Rust 1.95.0. The node and the probe are never executed.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-17
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
```
