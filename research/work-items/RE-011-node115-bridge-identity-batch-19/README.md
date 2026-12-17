# RE-011 · #3917 · Validator set member comparison

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two bridge state steps, 0x44d69f0 and 0x44d7f10, call 0x392b930 to compare
a proposed validator set with the recorded one. What does it compare?

## Result

| VA | Bytes | Outside 6 RELA fields | Raw equal |
| --- | ---: | ---: | ---: |
| 0x392b930 | 1264 | 1240/1240 | 1240 |

It is the standard equality of a `BTreeSet` of 48-byte
[rows](../../../src/bridge/src/finalize_set/members.rs): a `u64`, then two
20-byte fields. Lengths are compared first, then rows in order until one
differs. The [set type of batch 17](../RE-011-node115-bridge-identity-batch-17/)
left its members open, and this fills them in.

[Four tests](../../../src/bridge/tests/finalize_members.rs) cover the row
layout, insertion order, a change to every field of 200 rows, and the epoch.

## Verification and limits

- [verify.py](verify.py) checks both call sites, the FDE extent and all six
  relocations. The three panic locations are read from the compiled object
  and agree with the target in file, line and column. 6 omitted masks and
  31 changed bytes are rejected.
- Addresses were read from the target, not predicted, so the window is
  relocation qualified. 24 bytes stay open.
- The match depends on the build: ThinLTO, two codegen units and one other
  user of the set. The [probe](probe.rs) uses its clone. Without another
  user, or with 1 or 16 units, the body has 1196 bytes. The original unit
  split is unknown.
- A map with empty values has the same node layout, so the code does not
  show which was written. Field names are inferred, and which address is
  which is unknown.
- The rest of the bridge denominator is outside this result. No gate
  changes.

## Offline replay

Rust 1.95.0. Nothing here is executed.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-19
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
```
