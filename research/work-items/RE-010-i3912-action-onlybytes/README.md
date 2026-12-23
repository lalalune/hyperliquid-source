# RE-010 / #3912 · `Action::serialize` over rmp-serde `OnlyBytes` (0x36b1570) and its SpotDeploy callee (0x3b5a620)

- Component: `action-wire` (issue #3912). Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node was only read, never executed.
- Result (observation): two complete `.eh_frame` FDEs are equal to a Rust 1.95.0 ThinLTO rebuild outside their
  relocation fields, with equal CFI rows and no LSDA on either side.

| Window | Bytes | Raw-equal | Outside relocations | Relocations |
| --- | ---: | ---: | ---: | --- |
| `0x36b1570..0x36b15ff` `<Action as Serialize>::serialize::<rmp_serde OnlyBytes>` | 143 | 124 | 123/123 | 4 PC32 (`Action`, `SpotDeploy`, `type`, `spotDeploy`), 1 PLT32 to `0x3b5a620` |
| `0x3b5a620..0x3b5a623` `<SpotDeployAction as Serialize>::serialize::<TaggedSerializer<OnlyBytes>>` | 3 | 3 | 3/3 | none |

Both windows were unregistered on `origin/main` when this packet was written (`overlaps.py`: 0 overlaps).

## What the code is

rmp-serde 1.3.0 `Tuple::serialize_element` (BytesMode::ForceAll) first offers each element to the private `OnlyBytes`
serializer, whose `Ok` is `u8` and whose error is a unit struct, so the result is one byte (AL = 1 means `Err`). The
node inner signer writer `0x41d4870` does this for the action element of its three-element tuple and tests the low bit
at `0x41d49ad` (see `RE-010-node115-action-inner-writer/only-bytes`, which described this probe but did not rebuild it).

For the derived internally tagged `Action` (tag `type`), every arm builds serde `TaggedSerializer` (type_ident,
variant_ident, tag, variant_name, zero-sized delegate) and calls the payload `serialize`. With `OnlyBytes` every payload
serializer folds to `Err`, so 91 arms become `mov al,1; ret`. Only `SpotDeployAction` (arm 27, raw tag word 161)
remains a call: its instance sits in another codegen unit and is not imported, and there it folds to the three bytes
`b0 01 c3`. The jump table is gone; LLVM keeps the niche selector (`t - 0x86`, else arm 20) and two range checks.

## Build (the device and why)

`harness/` is a copy of `RE-010-alt-action-serializers/harness` (same `Cargo.toml` and `Cargo.lock`, same payload crate
`src/node115-alt-trading-action-serialize`) plus one function, `forced`, that serializes `(u64, u64, &Action)` with
`BytesMode::ForceAll`. The two `u64` elements stand in for the node address elements; they do not reach the compared
functions. Which payload instances stay out of line is decided by the codegen-unit merge of the harness crate, so the build
uses 2 units with feature `inline-maps` (an existing feature of that harness) and builds through the fixed path
`/tmp/node115-i3912-action-onlybytes` (a symlink to the checkout, created and removed by `check.py`), because cargo hashes
the absolute path into crate names and rustc orders units by name. The partition is a build device, not a claim about how
the node crates are split.

`offline.log` also keeps the exploratory sweep (a scratch copy at another path): most unit counts leave `VoteGlobalAction`
and/or `Hip3DeployAction` out of line as well (114 to 350 B); `inline-maps` at 2 units was the one setting found that left
exactly the SpotDeploy call, 143 B. The negative results are kept there.

Inference, not proved here: in #115 the `VoteGlobalAction` and `Hip3DeployAction` instances for this serializer were
inlinable into the `Action` unit while the `SpotDeployAction` one was not.

## Reproduce

From the repository root, offline, with rustup toolchain 1.95.0 and the cargo registry cache the RE-010 harness uses:

```sh
python3 research/work-items/RE-010-i3912-action-onlybytes/check.py          (build and compare, about 4 minutes)
python3 research/work-items/RE-010-i3912-action-onlybytes/check.py --write  (also rewrites bodies.bin and records.json)
python3 tools/run_tests.py --only tests/test_action_wire_i3912_action_onlybytes_115.py
(cd research/work-items/RE-010-i3912-action-onlybytes && sha256sum -c MANIFEST.sha256)
```

`check.py` asserts the ELF digest, finds each candidate by symbol pattern and exact FDE length in the relocatable objects,
masks only the recorded relocation fields, checks every string referent byte for byte on both sides, checks that the call
resolves to `0x3b5a620` and to the SpotDeploy instance, and compares rebased CFI rows.

Scope: these two functions only. No gate is claimed; other `OnlyBytes` users and whole-component identity stay open.
