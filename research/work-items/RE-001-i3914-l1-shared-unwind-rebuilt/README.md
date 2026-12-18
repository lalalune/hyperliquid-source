# RE-001 #3914: unwind and exception records of 21 l1-shared windows against rebuilds

- Component: l1-shared. Issue: #3914 (unwind and exception records of registered windows).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: a comparison of non-code records for 21 registered windows. No window, credit or gate change.

## Question

Code windows compare `.text` bytes. Each function also has a record in `.eh_frame` (the CIE it uses and its
CFA program) and, when it has cleanups, an exception table in `.gcc_except_table`. The
[data surface packet](../RE-001-i3914-l1-shared-data-surface/README.md) counted 339 such records for l1-shared
windows and 44 exception tables, and left open whether rebuilt source produces the same ones.

## Result

[verify.py](verify.py) rebuilds six earlier probes from their committed sources, links them, and compares for
each window: the CIE (augmentation, alignment factors, return register, initial instructions), the FDE CFA
instructions with trailing padding removed, and the call-site table of the exception table (start, length,
landing pad and action, all relative to the function).

| Rebuild | Windows | Exception tables | Equal |
| --- | --- | ---: | --- |
| RE-010 action-logic `std_logic` | `0x38bcb80`, `0x421a3c0`, `0x421a520`, `0x46f3fc0` | 0 | 4 of 4 |
| RE-007 stream-e2 `lib.rs` | `0x1543ce0`, `0x1553730`, `0x57c3c90` | 0 | 3 of 3 |
| RE-001 high-readers probe | `0x469a0e0`, `0x469a190`, `0x469a280`, `0x50ba870`, `0x50ba930`, `0x57c3c90` | 3 | 6 of 6 |
| RE-010 signature-tracker-add probe | `0x368fa30` | 1 | 1 of 1 |
| RE-010 quorum-and-get-twins probe | `0x3686fc0`, `0x3687710`, `0x5373810`, `0x53779c0`, `0x5377df0` | 5 | 5 of 5 |
| RE-010 nonce-set harness | `0x2923c30`, `0x4227d30`, `0x5b07c50` | 3 | 3 of 3 |

That is 22 comparisons over 21 distinct windows (`0x57c3c90` is rebuilt by both RE-007 and high-readers), all
equal, with 12 exception tables of 3 to 9 call sites. The readers tables have three call sites with one landing
pad, for example
`(0, 77, 0, 0), (77, 20, 131, 0), (97, 65, 0, 0)` for the JSON nonce reader `0x469a0e0`. Every window has its
registered extent and component l1-shared.

The records are not all alike: the 21 windows have 14 distinct records. Three leaf functions (`0x1553730`,
`0x421a3c0`, `0x421a520`) have no CFA instructions at all, so for them the check only shows that the rebuild
does not save registers either.

## Limits

- 21 of the 339 l1-shared unwind records and 12 exception tables. The others need the probes of their
  own packets.
- Two `jem_serde` windows of RE-010 action-logic, `0x2923da0` and `0x4227e90`, are not compared: that build
  needs `rmp-serde 1.3.1`, which this box cannot fetch offline. Its third window, `0x4227d30`, is covered by the
  nonce-set harness.
- Type tables and action records are only measured (their byte count), not decoded; the call-site rows are decoded in full.
- The RE-007 object is linked with `cc -shared` only so that the records get resolved; no code is run.

## Reproduce

```sh
python3 research/work-items/RE-001-i3914-l1-shared-unwind-rebuilt/verify.py
python3 -m unittest -v tests.test_l1_shared_unwind_rebuilt_115
```

Needs rustc 1.95.0 with cargo, the crates of the four cargo probes in the local cargo cache, a C compiler driver,
pyelftools and the repository `tools/fde_extents.py`. Output is in [offline.log](offline.log).
