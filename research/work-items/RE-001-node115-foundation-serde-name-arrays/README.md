# RE-001 #3906: 8 serde name arrays (FIELDS) read only by foundation code, as data windows

- Component: `foundation` (issue #3906), data closure. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. Addresses are ELF
  virtual addresses.
- Claim status: observation for the 8 arrays of `(pointer, length)` pairs in `.data.rel.ro` (20 names, 320 B, 40
  relocation words): each is raw-equal to the array a rustc 1.95.0 probe emits for the same names. Inference for the
  owner, taken from the component of the registered code windows that read them. Partial: the foundation data closure
  stays open. No code window, denominator or gate change.

## Result

| Array | Names | Read by |
| --- | --- | --- |
| 0x6432b78, 0x6483c28 | `l, leverage, raw_usd, u` | 0x25d70f0, 0x420aa40 (`Leverage` deserialize) |
| 0x6440920, 0x648c390 | `user, usd` | 0x289b1a0, 0x36784f0 (`QuorumStatus<UserAndUsd>`) |
| 0x6440940, 0x648c3b0 | `destination, usd` | 0x289ae20, 0x3678c30 (`QuorumStatus<DestinationAndUsd>`) |
| 0x643e1b8, 0x64915e8 | `last_bucket, bucket_millis` | 0x2895850, 0x469b8c0 |

Registered as 8 data windows in
[fp-foundation-serde-name-arrays.json](../../data-windows/fp-foundation-serde-name-arrays.json). [offline.log](offline.log)
holds every step.

## Method

[names.py](names.py) is the script of
[RE-007-i3916-risk-serde-name-arrays](../RE-007-i3916-risk-serde-name-arrays/README.md) with the owner changed to
`foundation` (same extent rule, probe build, object reader, verifier and shard writer). An array is kept when every
referencing function is a registered code window and the untagged ones are all `foundation`.

## Limits

- The names, their addresses and the relocation addends were read from #115 (`.rela.dyn`). Equality confirms the layout
  and the names, not the Rust type. The name texts in merged `.rodata` are not registered here.
- The scan skipped 969 candidate arrays because a referencing function is not an untagged foundation window, 3 with
  no element count common to all readers and 2 that overlap a registered data window. Of the 52 `str slice array`
  rows open in the foundation data closure, the other 44 are also read by code of other components (or unregistered
  code) and are not claimed here.
- If the referencing code windows move to another component (for example the `Leverage` and transfer readers to an
  action component), these windows should move with them.

## Reproduce

```sh
P=research/work-items/RE-001-node115-foundation-serde-name-arrays
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/names.py --verify
python3 tools/run_tests.py --only tests/test_foundation_serde_name_arrays_115.py
```
