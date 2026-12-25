# RE-009 #3910 · Eight storage windows compiled with their reconstructed callees

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Addresses are ELF virtual addresses. The programs are compiled only, never run.

Question: seven registered storage windows had no harness record in the
[closing table](../RE-009-i3910-storage-closing-table/README.md). Their code was equal to #115, but nothing recorded
what the compiled code calls. An eighth, 0x3d4c6a0, had one differing callee. Does one build with the reconstructed callees name the same things as #115?

## Result

Yes. All 8 windows (3,841 B) have the code of #115 outside relocation fields, and every one of their 119 references is
equal, except 3 operands in `save` that address a writable static, whose content cannot be compared.

| Window | Bytes | Fields | Program |
|---|---:|---:|---|
| 0x232e7d0 three archive readers from their routes | 537 | 13 | `save/`, binary `readers` |
| 0x38c2e00 EVM checkpoint save | 1,073 | 25, 3 to the static | `save/`, binary `save` |
| 0x3c29090 account element | 384 | 10 | tables |
| 0x3c29210 contract element | 351 | 14 | tables |
| 0x3c29370 storage element | 312 | 10 | tables |
| 0x3d4c310 account delete | 301 | 15 | tables |
| 0x3d4c440 slot batch delete | 601 | 17 | tables |
| 0x3d4c6a0 slot delete | 282 | 15 | tables |

Classes and rules are those of [RE-009-i3910-storage-reference-check](../RE-009-i3910-storage-reference-check/README.md):
a callee is equal when its own code is equal outside its fields. This is one level deep; it does not compare what the
callees refer to. No window, credit or gate changes.

## What had to change

- **0x38c2e00** was compiled with stand-ins for its two checkpoint writers. Here it calls the reconstructed
  `checkpoint_shard` (0x1692ca0) and `checkpoint_evm` (0x1692ff0) of the
  [checkpoint group](../RE-009-i3910-storage-checkpoint-group/README.md). Both have the code of #115 in this build.
  `checkpoint_evm` returns the directory and a flag; `save` keeps only the directory. A `to_string` or `into_owned`
  in the branch gives the same code, so the original spelling stays open.
- The `db` crate needs `codegen-units = 16` written out. With the default of the same number rustc also merges small
  units, and `checkpoint_evm` grows from 560 to 2,309 B.
- **0x3d4c440** and **0x3d4c310** came from
  [RE-009-i3923-abci-slot-batch](../RE-009-i3923-abci-slot-batch/README.md), whose README left two callees open: the row
  iterator (302 B, #115 has 288) and `DBCommon::write` (368 B, #115 has 365; the slot delete 0x3d4c6a0 calls it too). The iterator calls the drop of the row
  error through the GOT when the row type is in an upstream crate, and directly, as #115 does, when it is in the same
  crate. With seven units and one unused function all of them have the code of #115 in one build.

## Limits

- The unit count and the unused function `filler` are devices of this harness. They choose where rustc puts unit
  borders and say nothing about the original source.
- `write`, called by the helper 0x38c2580 of `save`, is a stand-in for the evm function 0x422f030 (740 B). 0x38c2580
  itself has the code of #115; its call of the writer and one source position differ. It is no storage window.
- 21 operands name `malloc` or `sdallocx`: the probe allocator of the slot batch declares them without the `_rjem_`
  prefix. They are compared by name with the jemalloc entry that #115 calls. All other operands except the static follow
  from the content of the compiled referent. This is a comparison with #115, not a blind placement.
- Names are inferred.

## Reproduce

```sh
python3 -B research/work-items/RE-009-node115-storage-4of4-dec24-linked-callees/verify.py --self-test
python3 -B research/work-items/RE-009-node115-storage-4of4-dec24-linked-callees/verify.py --rebuild --controls --self-test
```

The second command needs rustc 1.95.0 and libclang 18. It builds both programs twice from the crates of this repository,
offline and with an empty `CARGO_HOME`, and once with the row type upstream, where five calls must reach other code.
Output: [offline.log](offline.log).
