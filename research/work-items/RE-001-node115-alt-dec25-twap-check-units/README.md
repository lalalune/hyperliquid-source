# RE-001 node #115: the TWAP checks of the second instance (foundation-alt, Dec 25)

Component `foundation`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: [RE-001-i3906-foundation-dec24-wave26](../RE-001-i3906-foundation-dec24-wave26/README.md) matched one check of
all spot TWAPs and one of all perpetual TWAPs. Does the same source give the four uncovered functions of the same shape
at 0x5a18b30..0x5a1bca6?

## Result

| Start | Bytes | Raw equal | Function | Exchanges in the state |
|---|---:|---:|---|---|
| 0x5a1a490 | 3,078 | 2,988 | check of all spot TWAPs | not read |
| 0x5a1b0a0 | 3,078 | 2,988 | check of all spot TWAPs | not read |
| 0x5a18b30 | 3,244 | 3,131 | check of all perpetual TWAPs | +0x7c0 |
| 0x5a197e0 | 3,244 | 3,130 | check of all perpetual TWAPs | +0x1330 |

Four complete `.eh_frame` functions, 12,644 bytes. All bytes outside the 472 operand bytes are equal.

## Observations

* The source is that of wave 26. Its only change is the constant `MORE`, the number of words between the asset metadata
  and the exchanges. The feature `wide` sets it to 574 in place of 208.
* 0x5a197e0 differs from 0x5a18b30 outside its operands in two loads only: +0x1338 and +0x1340 in place of +0x7c8 and
  +0x7d0, the pointer and length of the exchanges. So the node has this check for two states of different size.
* Two callees agree with that. 0x5a197e0 calls the price insert 0x4da45a0, which is registered with its exchanges at
  +0x1330, and 0x5a18b30 calls 0x4da3d30, registered with +0x7c0. The finish functions they call, 0x5a18190 and
  0x5a17dd0, are registered for a `LongState` and a `ShortState`.
* 0x5a1a490 and 0x5a1b0a0 have equal code and differ in one callee, the finish function (0x5a18840 and 0x5a18550). One
  compiled body is compared with both, each with its own destinations.

## Limits

* 54 operands are recorded as `NOT PROVEN` in [records.json](records.json), because the harness has stand-ins for the
  callees: tree step, `L1Map::find`, lazy price insert, finish, start and removal functions, tree iterator drop, and the
  drop of the error type with its vtable. They reach a function start of the node, and their identity is not claimed.
* The meaning of the two states is not known. `State`, `MORE`, `wide` and all other names are inferred.
* The owner table lists the four functions only as leads (dex-registry, exchange). The component follows the wave 26
  windows of the same source.
* Six codegen units and the other devices listed in wave 26 arrange codegen and are no claims about the node.

## Reproduce

From the repository root, rustc 1.95.0. `harness/Cargo.lock` has no registry entry. `--rebuild` compiles each of the two
layouts twice, each time with a new empty `CARGO_HOME`, and requires equal functions and records.

```sh
p=research/work-items/RE-001-node115-alt-dec25-twap-check-units
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 -m unittest tests/test_foundation_alt_dec25_twap_check_units_115.py
```

`offline.log` holds the output.
