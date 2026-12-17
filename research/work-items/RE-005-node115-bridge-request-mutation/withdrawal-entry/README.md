# RE-005 #3917 bridge withdrawal entry and early returns

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c.

## Reproduce

From the repository root on Linux x86-64 with the tool versions in offline.log,
use the packet directory as p. Only reconstructed Rust runs.

```sh
python3 "$p/replay.py"
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml
cargo test --locked --offline --release --manifest-path src/bridge/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Runtime logs: offline.log contains the original ELF VAs, bytes, selected
  decoded ranges, readelf FDEs and static checks followed by both test runs.
  The .text file offset is VA minus 0x1000. No captured execution.
- Test results: Both profiles passed with the existing src/bridge/Cargo.lock.
  No independent reproducible-build or compiled identity comparison, masks,
  window registration or gate requested.
- Proof of change: The base bridge suite had six integration tests and no
  withdrawal entry gate. src/bridge/src/state.rs now implements that gate.
  tests/withdrawal_entry.rs adds two cases covering the unsigned boundary,
  skipped callback, helper tags, byte order and full error image.

## Observations and comparison

The bridge2.rs location xref at 0x44d7e3b (RE-001-node115-location-44d7e3b)
falls inside [0x44d7b10,0x44d7f07). At 0x44d7b28 RBP receives input +40.
Unsigned >= 922337203685477580 branches to 0x44d7caf, storing 0x154 and
the original word at +8, then returning without consulting the helper.
Otherwise the call at 0x44d7b76 resolves via RELATIVE slot 0x64e6478 to
0x36ca5b0. Its output buffer starts at rsp+96. The sampled helper exits
write 0x9b, 0x2b or 0x1a2. For any tag except 0x1a2 the replay tracks
the scalar and vector moves to recover all 112 byte origins, including
the two overlapping bytes at +96 and +97. Corrupting cutoff, branch,
call displacement, tag or final vector destination fails the checks.
Success saves +2..+34 at rsp+0x110 for the tag-1 argument at 0x44d7daa.

## Limits

Amount is inferred from the subsequent nested key and the parent packet.
Rust represents the early amount error logically and accepts only synthetic
initialized helper images. The native copy does not imply initialized padding.
Helper internals, authorization and later mutation remain open. Next trace
the keys into the owner+0x98 lookup.
