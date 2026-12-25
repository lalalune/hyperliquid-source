# RE-006 #3911 · Blind relocation placement of 17 transport windows, wave 8

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; neither the node nor a harness program is run.

Question: do the compiled bodies of these registered windows equal #115 in every byte, relocation fields included, when
the fields are placed without reading the windows?

## Result

17 windows, 4,968 bytes, are equal to #115 after blind placement ([records.json](records.json), [placed.bin](placed.bin)).

| Windows | Bytes each | Function | Harness |
|---|---|---|---|
| 0x24b8a80 0x2afce10 0x2cc9a70 0x2e220e0 0x5a8b000 | 293 | `NodeIp` as `Debug` | [harness/](harness/) |
| 0x26a0fe0 0x5a2d200 | 296 | `&NodeIp` as `Debug` | [harness/](harness/) |
| 0x1c54130 0x22fa5f0 0x2428dc0 0x24aa600 0x26a8640 0x2775670 0x2a94a40 0x2dd8a20 | 270 | channel sender drop | probe of [channel-forwarder-workers](../RE-012-node115-channel-forwarder-workers/) |
| 0x567bc40 | 259 | `ProfiledRwLock::with_tracking` | `lock-drop` of [unwind wave 2](../RE-006-node115-transport-4of4-dec24-unwind-wave2/) |
| 0x4f33bb0 | 492 | drop of the ABCI greeting hash | [transport-abci-decode](../RE-012-node115-transport-abci-decode/) |

No registry entry and no gate is changed. The windows belong to other shards; their owners can take the result over.

## Method

The windows are `0xCC` in the image that the placement reads. Four rules are new and described in
[units.py](units.py): `run`, `piece`, `follow` and `stated`. The others come from the earlier waves.

- `run` places the `(` and `)` of core's tuple formatter by the constants that follow them in core's object. The harness
  prints a struct, a tuple and a map so that these constants are kept.
- `piece` places the two bytes `Ip`, which occur 89 times in `.rodata`. Seven copies are candidates with a reference.
  Each formatter has one candidate at least 44 times nearer than the next; for 0x26a0fe0 the factor is 5.6.
- `follow` places `<&Ipv4Addr as Debug>::fmt`, a forwarder of nine bytes with about 100 equal copies.

`stated` uses these identities. Each was established on the body of the function itself:

| Function | Identity | Packet |
|---|---|---|
| 0x5a8c3e0 | `Arc::drop_slow` of the channel, by layout | [foundation-channel-finalize](../RE-001-node115-foundation-channel-finalize/) |
| 0x5a8c0f0 | `Arc<AtomicU64>::drop_slow` | [consensus-identity-batch-15](../RE-008-node115-consensus-identity-batch-15/) |
| 0x51dda90 | `btree_map::IntoIter::dying_next` | [btree-bulk-far-copies](../RE-002-node115-btree-bulk-far-copies/) |

## Limits

- `stated` is weaker than the other rules. I chose which identities to look up after a trial had shown which callees
  were not placed and where the windows lead. The rule therefore shows that the windows agree with the other packets;
  it does not find the callee independently. It places 18 of 137 fields, in nine windows.
- The rules `run`, `piece` and `follow` were also developed on these windows: earlier versions placed fields wrongly and
  were changed. Within the image they read nothing of the windows.
- `piece` and `follow` rest on the link order. Only the final comparison shows that a choice is right.
- Left out: 0x5626340 and 0x567bb70 also place completely, but only with 0x5628d20 as the drop of the lock state, and
  that name comes from these windows. For 0x2ced620 two compiled functions have the code and place differently.
- The types of the harnesses are stand-ins with the layout of the originals. Equal code does not prove source names.

## Reproduce

```sh
python3 research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave8/verify.py --rebuild --self-test
```

This compiles four harnesses twice with rustc 1.95.0, each with an empty `CARGO_HOME` and no registry source, places
them and compares with the records, in about two minutes. Without `--rebuild` it checks the stored records in seconds.
[offline.log](offline.log) is the output.
