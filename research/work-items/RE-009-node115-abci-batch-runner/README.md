# RE-009 #3923 · the batch runner of apply_block

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: how does `apply_block` run the action batches of a block after the parallel
checks, and which functions does it call to do so?

## Result

18 complete FDE bodies, 4,594 bytes, are relocation-qualified with every relocation field
bound. **Two are first-party abci code: the batch runner 0x5486610 (263 bytes) and its
second copy 0x54864a0 (366 bytes).** The other 16 are the alloc, core and rayon code that the
runner instantiates and carry a `dependency` tag. All 18 are reached only from
`apply_block`. No gate changes.

| Role | #115 bodies | Bytes | Outside relocations |
| --- | --- | ---: | --- |
| batch runner | 0x5486610, 0x54864a0 | 263, 366 | 223/223, 318/318 |
| in-place collect, batches to replies | 0x5961480 0x59618e0 | 2 x 328 | 292/292 |
| in-place collect, drop the index | 0x5961310 | 356 | 328/328 |
| collect actions to indexed replies | 0x5b31fc0 0x5b324b0 | 2 x 262 | 234/234 |
| checked batch: slice, one, iterator, guard | 0x5951050 0x5950f40 0x5953400 0x59515a0 | 421, 261, 101, 92 | all |
| replies: slice, vector, guard, iterator | 0x59598a0 0x5b0a2d0 0x594dc60 0x5947f00 | 298, 99, 96, 104 | all |
| checked action iterator drop | 0x59d2e10 | 260 | 236/236 |
| `vec::Drain` drop, rayon `Drain` drop | 0x5820a90, 0x5b17360 | 474, 223 | 434/434, 191/191 |

## Observations

- The runner reads the clock, maps every batch in parallel with rayon and collects the
  results. It then makes an empty tree, and maps the batches in order on one thread.
- The second copy passes the start time to 0x5b2a130 when the option at exchange +0x12a0 is
  set. The first copy reads the clock and does not use the value. Its caller is 0x5a04e40;
  the second copy's is 0x5a06600.
- A check result is 112 bytes. Tag 0x1a2 is success and then carries one byte and three
  20-byte values from +3. 0x5921e20 writes 0 to that byte. Earlier packets modelled this as
  an optional error. Their bodies do not depend on the payload.
- A reply is 64 bytes: a 40-byte enum whose variant 0xf holds a string, and an optional
  20-byte value. An 8-byte index follows it until the replies are back in their original order.

## Read from the disassembly, not matched

The probe contains this logic, but these bodies do **not** match and are not registered.

- Per batch, 0x58679a0 and 0x5868030 (881 bytes): call a gate (0x3c3cfc0), then admission with
  the batch user twice and the nonce (0x560dca0 or 0x560dbb0). An admission error is dropped
  and the batch counts as refused. The committed probe compiles to 779 bytes. The difference is
  one kept copy of the user and one move of the error.
- 0x548c8e0 (1,358 bytes) splits the checked actions into four lists: tag 0x86,
  `is_alo_only`, `is_cancel`, and the rest. They are joined in that order.
- Per action, 0x5867480 and 0x5865d80 (1,310 bytes): for a refused batch, add the user to the
  tree and reply with error 0xc6. Otherwise execute the action (0x54848e0 in the first copy).
  Both add one to the optional counter at exchange +0.
- Replies are stable-sorted by index, and the index is removed.

## Inferences and unknowns

- All names are inferred. So is the source shape; other source with the same effect is possible.
- The meaning of the tree is inferred from its one insertion. The meaning of the three 20-byte
  values, the gate and reply variants 0 to 0xe is unknown.
- `callee_body_equal` in compiled.json is false for the open bodies above, for rayon's
  `collect_with_consumer` (0x564b5f0, 0x564bab0) and for stand-in drops (0x5951270, 0x5b1b250,
  0x59557a0, 0x5b232a0). It is null for 0x5b2a130, 0x562c6e0 and 0x562f3b0, which have no
  separate body under that name in the probe object. Those calls are bound by symbol only.
- 17 bodies need five code generation units and 0x5820a90 needs sixteen. The real unit layout is
  unknown. LSDA and unwind metadata are not compared.
- The rayon `Location` is compared below `rayon/src/`, because #115 was built from another
  directory.

## Windows without credit

0x59618e0, 0x5b324b0 (590 bytes) no longer have a registry window. Each body equals a registered one outside the
relocation fields, but its calls reach other copies of the callees. One source body takes credit for
one set of destinations only (see `RE-001-node115-shared-source-rule-h-census`). The comparison
above stays valid.

## Evidence

- Change types: non-ui
- Proof of change: 18 bodies with no earlier window, compared in [compiled.json](compiled.json).
- Test results: [test_abci_batch_runner_115.py](../../../tests/test_abci_batch_runner_115.py)
- Runtime logs: [offline.log](offline.log), rustc 1.95.0, rayon 1.10.0 and rayon-core 1.12.1
  from sources vendored in this repository, built with an empty cargo home. No captured code
  was run.
- Controls, all rejected: no histogram call in the second copy, the call moved after the tree
  exists, no clock read, a vector instead of the tree, the success tag one lower, and a
  sixteen-byte index. Each body also rejects an opcode mutation and detects a destination
  mutation.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-batch-runner/record.py --out work/batch-runner
python3 -B -m unittest tests/test_abci_batch_runner_115.py
(cd research/work-items/RE-009-node115-abci-batch-runner && sha256sum -c MANIFEST.sha256)
```

Pass --write to regenerate bodies.bin and compiled.json.
