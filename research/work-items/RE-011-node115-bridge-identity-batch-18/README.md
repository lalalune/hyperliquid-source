# RE-011 · #3917 · Finalization vote decision wrappers

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The state steps in [batch 16](../RE-011-node115-bridge-identity-batch-16/)
and [batch 17](../RE-011-node115-bridge-identity-batch-17/) call 0x3f0eb10
and 0x3f0e920 to vote. Is that one generic function?

## Result

| VA | Key and value | Bytes | Outside 7 RELA fields | Raw equal |
| --- | --- | ---: | ---: | ---: |
| 0x3f0e920 | epoch, none | 488 | 460/460 | 461 |
| 0x3f0eb10 | withdrawal key, 32-byte hash | 618 | 590/590 | 591 |

[vote](../../../src/bridge/src/vote_decision.rs) compiles to both bodies.
It records the vote in a callee, 0x368b9d0 or 0x368c5b0. If that decides
the entry, the callee returns two signer maps and the recorded value. The
wrapper returns its key with that value, then releases both maps. The hash
that reaches the state step is therefore the recorded one.

The first map has 32-byte rows. The second owns no memory in flat form,
so its rows are modelled as empty. Returning the maps as one pair moves
their release out of line and does not match.

[Three tests](../../../src/bridge/tests/vote_decision.rs) cover both
outcomes and the release order.

## Verification and limits

- [verify.py](verify.py) checks both calls from the state steps, every
  call and GOT slot, and that the two bodies share six of seven callees.
  The compiled release of the second map also matches its call target
  0x3f46120 outside relocations. 14 omitted masks and 44 instruction
  changes are rejected.
- Destinations were read from the target, not predicted, so both windows
  are relocation qualified. 54 bytes stay open.
- The [probe](probe.rs) adds other users of the two tree iterators, which
  keeps their step function out of line as in the target.
- The recording callees hold the counting rule and are not rebuilt here.
  Map contents, voter and history are opaque. Original names are unknown.
- The rest of the bridge denominator is outside this result. No gate
  changes.

## Offline replay

Rust 1.95.0, default ThinLTO import limits. Nothing here is executed.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-18
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
```
