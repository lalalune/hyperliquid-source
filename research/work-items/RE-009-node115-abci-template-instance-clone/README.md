# RE-009 · Clone of the outcome template instance: nine copies matched

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured executable is only read statically. No gate changes.

## Result (offline.log, records.json)

One compiled function matches nine node functions of 456 bytes, 4,104 bytes in total. In each copy all 400
bytes outside relocation fields are equal, and the 14 relocation fields bind one to one.

0x233bca0, 0x2941180, 0x2cead30, 0x3d37830, 0x5115b70, 0x520d500, 0x5434960, 0x5679d10, 0x5b6c8b0

The census over every FDE of the same size returns exactly these nine addresses. Method and checks are those of
RE-009-node115-abci-config-readers/harness.py. The credit is action-wire, the type being an action payload.

## What fixed the source

- The fields are cloned in the order text, map, text, and stored at 0, 0x30 and 0x18.
- The map is an enum of a ring buffer or a tree behind two newtypes, and each text is a newtype over String.

## Inferences

- The type and field names come from UnvalidatedTemplateInstance in src/node115-alt-trading-action-deserialize,
  whose declaration has this field order and these wrappers. The names are not visible in the matched bytes.
- The copy 0x2cead30 is called by the OutcomeDeploy dispatcher 0x2c59960 (see
  RE-001-node115-outcome-template-namespace), which agrees with that type.

## Limits

- The clone is written out as derive(Clone) expands and marked inline(never). The node keeps it out of line on
  its own; the small stand-in enum of the probe would inline it.
- The callers, the clones of the action enums, are not reconstructed here.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-template-instance-clone/check.py --out SCRATCH_DIR
    python3 -m unittest tests/test_abci_config_readers_115.py
