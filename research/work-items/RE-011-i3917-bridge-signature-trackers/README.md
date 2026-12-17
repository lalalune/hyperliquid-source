# RE-011 #3917: three more node #115 signature tracker `add` functions and five library functions they reach

Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Neither ELF is executed.

## Result

`probe/`, built by `cargo +1.95.0 build --offline --locked --release` (opt-level 3, ThinLTO, overflow checks, default
codegen units, no registry dependencies), contains functions equal to eight complete FDEs (11,102 B) in every
non-relocation byte: 10,538 of 10,538. Two builds are identical.

| Function | Bytes | Contents | Direct caller |
|---|---:|---|---|
| `0x368b9d0` | 3,035 | `add`: `u64` key, empty digest, no recorded value | `0x3f0e952` in `0x3f0e920` |
| `0x368e2e0` | 3,020 | `add`: `u64` key, empty digest, 72-byte value | `0x44d6fbe` in `0x44d69f0` |
| `0x368acd0` | 3,316 | `add`: (20-byte, `u64`) key, (20-byte, `u64`) digest, 72-byte value | `0x44d7765` in `0x44d7210` |
| `0x391ca70`, `0x3920e40` | 403, 424 | `BTreeMap::clone` subtree helper, uninhabited key | |
| `0x4584da0`, `0x458ac40` | 577, 35 | `VecDeque::clone`, uninhabited key | |
| `0x3da68b0` | 292 | drop of a `Vec` of (`u64`, record) pairs | |

The three `add` functions are instances of the generic function in `RE-010-node115-signature-tracker-add` (`0x368fa30`)
and `RE-010-node115-signature-tracker-pair-add` (`0x368eeb0`). All five carry the panic `Location`
`l1/src/raw_signature_tracker.rs:231:9`, so they are registered under that file's component, `l1-shared`. The other
five are Rust library code and are registered as `rust-alloc` dependencies.

## Method

`verify.py` starts at the three `add` functions and follows direct calls. `fields.json` lists all PC-relative fields
of 11 functions. For each field the verifier checks the exact target address, and that the probe field reaches the
named symbol, import or `Location`. It also checks that one target function always maps to one probe function and the
reverse. Two pairs are exempt because the target holds two copies of the same function (`0x36d3780`/`0x36d5270` and
`0x4553460`/`0x45596d0`); the verifier proves that the copies have the same bytes and destinations.

`0x3ccef30`, `0x3da9620` and `0x3d8b360` are registered by other packets. They are compared only because the walk
passes through them, and are not claimed here. The probe also has equal bodies for `0x38f5970`, `0x393f5f0`,
`0x3d89f40`, `0x45303d0` and `0x4530fe0`, which another packet registered first; they are left out.

`fields.json` was generated from the two disassemblies. The target addresses in it are observations of the target, not
predictions of the source.

## Observations

- The only signer kind with a value is a 32-byte key. The second kind has no value: its maps
  are still cloned, iterated and dropped. The target names this type: the clone helpers call `0x34affe0`, whose panic
  string at `0x797d20` is "attempted to instantiate uninhabited type `hard_quorum_policy::NoVoter`".
- A signer must be in the map of 72-byte rows of the current epoch. A missing epoch builds and drops an error of the
  418-variant type (`0x36dae30`) and counts as "not a member".
- A vote for a digest other than the accepted one is ignored.
- The vote count limit (2,200) and the final collection of ten entries are the same as in the two earlier packets.

## Inferences (needed for byte equality; names are ours)

- Digest and key are passed by value to a function handling one signer, which clones the key and digest again.
- The signer iterator is in a different module from the tracker.
- The epoch lookup returns a `Result` that is turned into a `bool`.
- `first` in `Votes::clone` is cloned through a local variable. Other source forms may have the same effect.

## Limits

- Names of types, fields and functions are ours, except `NoVoter`.
- Callees outside `fields.json` are compared only as call destinations. Several are stand-ins whose size differs from
  the target: for example the vote count functions `0x4352850`, `0x4353290` (889 B, probe 2,395) and `0x43523d0`
  (1,150 B, probe 2,662), the ten-entry collection `0x3dc7f10`, `0x3dd7f00`, `0x3dbb6b0` (834 B, probe about 1,250) and
  the error drop `0x36dae30` (842 B, probe 392). None of these is claimed.
- `Votes::quorum` in the probe for `0x36872c0` has the target size but nine different bytes. It is registered by
  another packet and not claimed here.
- `a368d380` in the probe is an attempt at `0x368d380` and does not match (3,823 B against 3,933 B). It stays in the
  probe because without it rustc emits a different `0x3ccef30`, which the walk needs.
- `0x368c5b0` is a fifth instance. The best attempt has the right size but copies the digest and the cloned votes in
  the other order at `0x368cffb..0x368d046`. It is not in this packet.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-signature-trackers/verify.py
```

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift.
