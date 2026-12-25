# RE-011 #3917: 4 serde name arrays (FIELDS / VARIANTS) of bridge readers as data windows

- Component: `bridge`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: 4 arrays of `(pointer, length)` pairs in `.data.rel.ro` (2 distinct name lists) are referenced only by
  registered `bridge` code windows without a `dependency` tag. A rustc 1.95.0 probe emits each list as one
  `.data.rel.ro` input section of 16 bytes per name, and all 4 target arrays are raw-equal to the probe array with the
  same names. They are registered as 4 data windows (320 B, 20 relocation words) in
  `research/data-windows/fp-bridge-serde-name-arrays.json`.
- No code window and no gate changes.

| Array | Names | Referenced by (registered bridge windows) |
| --- | --- | --- |
| `0x643e050` | `Deposit, InvalidatedWithdrawal, RequestedWithdrawal, FinalizedWithdrawal, FinalizedValidatorSetUpdate, RequestedValidatorSetUpdateEvent` | `0x28641d0`, `0x2864770` (visit_bytes), `0x2864d00` (RMP visit_str), `0x2864e60` (JSON visit_str) |
| `0x648a528` | the same 6 names | `0x4445a30`, `0x4445fd0`, `0x4446560`, `0x44466c0` (the same four visitors, second copy) |
| `0x64bc6c0` | the same 6 names | `0x5ae4080`, `0x5ae4620` (third copy) |
| `0x648a478` | `i, a` | `0x44d4250` (JSON reader of the two-field record that the band-2 Bridge2 reader `0x40b5b20` calls) |

The six names are the variants of the bridge event enum (the `e` field of the Ethereum event id). The array of the
same `i, a` list at `0x643e000` is not claimed: one of its two readers, `0x28e6930`, is an action-wire window.

## Method and limits

- The script is `RE-006-i3915-orderbook-serde-name-arrays/names.py` with the owner filter, paths, ids and crate name
  changed to bridge. `names.py --scan` takes every `.data.rel.ro` address some function refers to (reference graph of
  RE-001-node115-fde-component-ownership) whose first slot is a pointer to an identifier and its length, follows pairs
  up to the next referenced address, and takes as element count the largest immediate (1..63) that every referencing
  function moves into a register within six instructions of its RIP-relative `lea` of the array. For all 4 the count
  equals the run length. Arrays with any referencing function that is not an untagged bridge window are skipped
  (978 arrays), as are arrays that
  overlap a registered data window.
- Owner: the windows follow the owner of the referencing code. If those windows move, these should move with them.
- Limit: names, their addresses and the relocation addends were read from the target. Equality confirms the array
  layout (pointer words, lengths, count) and the names. The name texts sit in merged `.rodata` and are not registered.

## Reproduce

```sh
P=research/work-items/RE-011-i3917-bridge-serde-name-arrays
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/names.py --verify
python3 tools/run_tests.py --only tests/test_bridge_serde_name_arrays_3917_115.py
```

A rebuild needs Rust 1.95.0, Capstone and pyelftools: `python3 $P/names.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` from the current registry and `--register` the data windows.
`offline.log` holds the output of `--scan`, `--build`, `--objects`, `--verify` and `--register` from one run.
