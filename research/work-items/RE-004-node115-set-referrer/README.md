# RE-004 · #3913 · Referral by code

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Rust](src/lib.rs) over the published `indexmap` 2.10.0, `chrono` 0.4.38 and
`tikv-jemallocator` 0.6.0. Static only.

## Evidence

Change types: non-ui

Proof of change: one complete first-party FDE.

| ELF VA | Bytes | Result |
| --- | ---: | --- |
| `0x3c17590..0x3c17fb9` | 2,601 | 2,513/2,513 bytes outside 22 relocations equal, 2,522 raw equal |

Every relocation is bound to its linked destination, and the exception table is equal. Two
builds gave the same body, and flipping the low bit of any target byte made the comparison
fail. [records.json](records.json) has the target body, digests and bindings; the `.hex`
file is the Rust body after ThinLTO and before linking.

## Observations

The [earlier source packet](../RE-010-node115-set-referrer-source/README.md) describes the
behaviour and is credited for it. This body agrees with each of its six steps. New here:

- Six sites call the function through slot 0x64e50b0. No direct call reaches it.
- On success the 0xa5 error is built and dropped, by the call to 0x3d08df0. This is an
  eager `ok_or` on the last decrement. The zero-period and unknown-code errors are built
  only when returned.
- The two lookups and the insert inline the map source of the
  [builder approval packet](../RE-004-node115-approve-builder-fee/README.md), with the
  same bounds check at `base/src/l1_map/entry.rs` 64:17.
- The day count is chrono's own conversion from `NaiveDateTime` to Unix milliseconds.

## Inference and limits

- The error type has more variants with owned contents than this function uses. With
  one such variant the 0xa5 drop was optimised away.
- `entry_of`, `remove_user` and the other second users keep shared helpers out of line. A
  second user of the map insert stopped it from being inlined, so there is none.
- The unit count, ThinLTO, jemalloc and the inline attributes are reproduction conditions.
  They do not describe the original source or build.
- The file and line of our own bounds check differ from the target's. Its record is a
  relocation here, and only the linked record is checked.
- Callees are relocations, and our copies are not claimed to match them. Names are
  inferred. No component gate changes.

## Reproduce

Cargo needs the locked packages in its cache. The rebuilt program is not run.

```
python3 research/work-items/RE-004-node115-set-referrer/verify.py
cargo +1.95.0 test --locked --manifest-path research/work-items/RE-004-node115-set-referrer/Cargo.toml
python3 -m unittest tests.test_set_referrer_fee_115
```
