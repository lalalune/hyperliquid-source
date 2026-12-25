# RE-006 #3911 · Three more data windows named by transport functions, wave 7

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- Claim: observation. Three data windows, 68 bytes, in the shard `fp-transport-4of4-dec24-data-wave7.json`. No gate changes.

## Result

| Address | Bytes | Content | Named by | Harness |
| --- | ---: | --- | --- | --- |
| 0x7e142e | 20 | `Out of bounds access` | 0x476fb90, local semaphore entry | [local-semaphore](harness/local-semaphore/src/lib.rs) |
| 0x6496398 | 24 | Location `rmp-serde/src/decode.rs` 593:61 | 0x4761d30 | `alert`, RE-002-node115-config-median-user-state-readers |
| 0x6496cd8 | 24 | Location `serde_core/src/de/value.rs` 1096:17 | 0x4761430 | same |

The two Locations are tagged `vendored-crates`. Their file pointers are compared with `.rela.dyn` and the text they reach.

## Method

The checker is [data.py](../RE-006-node115-transport-4of4-dec24-data-wave1/data.py): an item counts only if a compiled function
with the code of a transport function names it in the same field, and its bytes equal #115.

- The folder `/home/ubuntu/hl/code_Mainnet/z_vendor` in the source paths is read from #115 and is an input of the build, as in
  [wave 2](../RE-006-node115-transport-4of4-dec24-data-wave2/README.md).
- `local-semaphore` cuts `local_semaphore()` out of `src/net-utils/src/ip_semaphore.rs`. #115 has the B-tree insertion inline and
  the ring insertion as a call. That needs two codegen units and a second caller of the ring insertion only. These settings
  reproduce the code; they do not show the original crate or units.

## Open

14 data addresses that transport functions name have no window
([list](../RE-006-node115-transport-4of4-dec24-identity-ledger/unregistered.txt)). Six are Locations of lz4_flex, whose release in this
repository has other lines where the code matches.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-data-wave7
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # two harnesses twice, about a minute
    python3 -m unittest tests/test_transport_4of4_dec24_data_wave7_115.py

[offline.log](offline.log) is the output of the second command.
