# RE-002 #3914: blob parameters by timestamp at 0x4309bf0 (`reth-chainspec` fork, `spec.rs`)

- Component ID: evm (dependency-tagged `vendored-crates`; private fork `z_forks/reth-chainspec`)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Base commit: `eee9bf78ac`. All addresses are ELF link-time VAs. Ends are exclusive.
- Claim status: observation (byte comparison) plus inference (names and the fork it belongs to)
- Scope: the 915-byte function `[0x4309bf0, 0x4309f83)` only (part list l1-shared-p01, where the
  owner table had it as a lead for `crate:alloy_evm` because its only caller is alloy_evm code).
  Excluded: its caller 0x433dc40, linking and whole-module equivalence.

Question: can a Rust model of the published function, built with rustc 1.95.0 and ThinLTO, give
this function's bytes outside relocation fields?

## Reproduce

From the repository root on Linux x86-64, with the crates of [harness/Cargo.lock](harness/Cargo.lock)
in the local Cargo cache (the build uses `--frozen` and fetches nothing):

```sh
p=research/work-items/RE-002-i3914-chainspec-blob-params-4309bf0
python3 "$p/verify.py"        # 3 offline builds (cgu 4, 16, 1), compare, require records.json/bodies.bin
python3 "$p/register.py"      # registry window and evidence pins
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the tool versions, the lockfile hash and the verifier output.
The probe and the node are never executed.

## Evidence (observations from #115)

- Boundaries: the `.eh_frame` FDE at 0x4309bf0 spans 915 bytes and has a `.eh_frame_hdr` entry.
  Its only caller is a direct call at 0x433de08 inside 0x433dc40 (alloy_evm, per the owner table).
- `RSI` is the 0x870-byte `ChainSpec` laid out by RE-002-i11388-chainspec-builder: hardforks at
  +0x710 (B-tree root +0x728, height +0x730), blob parameters at +0x740 (Cancun +0x740,
  Prague +0x780, Osaka +0x7c0, scheduled vector pointer +0x808 and length +0x810).
- The scheduled vector holds 0x50-byte `(u64, BlobParams)` rows; it is walked from the end
  (`rev().find(|(ts, _)| timestamp >= *ts)`) and a hit copies 64 bytes to `out+0x10` with tag 1.
- Otherwise three inlined B-tree searches compare the keys `"Osaka"` (0x45a5c0), `"Prague"`
  (0x45a5ba) and `"Cancun"` (0x45a5b4) with `memcmp` (GLOB_DAT slot 0x64dfb50) in that order. A
  missing key (value tag 6) or a condition other than `Timestamp(t)` with `t <= timestamp` falls
  through to the next fork; the last miss returns tag 0 (`None`).

## Model (inference)

The function is reth's `blob_params_at_timestamp` shape on the fork's `ChainSpec`:
scheduled parameters first, then `is_osaka/prague/cancun_active_at_timestamp`, each through
`ChainHardforks::fork` (`get(..).unwrap_or(Never)`) and `ForkCondition::active_at_timestamp`.
The harness is a copy of the RE-002-i11388 harness with one added `EthereumHardfork::Osaka`
variant, the new methods appended to `z_forks/reth-chainspec/src/spec.rs`, and the function
kept by `black_box` in `src/main.rs`.

## Origin of the source

An earlier version of this packet said that no upstream reth or alloy source is used. That claim is withdrawn.

- `blob_params_at_timestamp` has the same statements as reth v2.4.1, `crates/chainspec/src/api.rs`
  (https://github.com/paradigmxyz/reth). `build` follows `crates/chainspec/src/spec.rs`, and
  `active_scheduled_params_at_timestamp` follows alloy-eips 2.5.0, `src/eip7892.rs`. 29 of the 39 code lines of
  [spec.rs](harness/z_forks/reth-chainspec/src/spec.rs) equal lines of reth, alloy 2.5.0 or alloy-hardforks 0.4.12.
- [types.rs](harness/src/types.rs) is the type file of [RE-002-i11388-chainspec-builder](../RE-002-i11388-chainspec-builder/README.md)
  with one variant more. 236 of its 306 code lines equal lines of reth-chainspec, alloy-genesis (alloy main of 2026-12-26),
  alloy-consensus, alloy-eips or alloy-hardforks.
- The counts leave out white space, comments, attributes and very short lines. The node's exact reth revision is not established.
  How the text came into the harness is not recorded.
- reth, alloy and alloy-hardforks are MIT OR Apache-2.0. The MIT texts are in [harness/](harness/LICENSE-reth-MIT) and the adapted
  parts keep those terms.

The byte comparison is unchanged. It confirms published code in the fork, not an independent reconstruction.

## Result

- 915 of 915 bytes compared: 891 raw-equal, the other 24 are the 6 relocation fields
  (3 PC32 hardfork names, 3 GOTPCREL memcmp calls), each bound to the #115 destination and,
  for the names, to equal bytes.
- Identical bodies at codegen-units 4, 16 and 1.
- Mutation controls (bit flip, target shifted by one byte, one relocation field unmasked) all fail
  to qualify.
- Not compared here: the unwind record (the bulk unwind run covers matched windows).
