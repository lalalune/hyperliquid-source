# RE-001 · L1Map placement replay across registry shards

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `3b009ed8c99dc52001b1c3e5f0d43c965e2daa83`.

The [function](../README.md) and [removal](../../RE-001-node115-map-removal-references/README.md)
replays both stopped at the first lookup of a live compiler result.
After the registry split, the inline list held none of the 243 required
records. All 205 function and 38 removal rows were in fp-foundation.json.
Loading the index alone could no longer validate the operand masks,
the prior bodies or the rejected trials.

Both tests now use the existing registry loader. The [offline runs](offline.log)
retain the two lookup failures and five passing checks. Reproduce from the
repository root with the following command.

```sh
python3 -B -m unittest discover -v -s tests -p 'test_map_*_references_115.py'
```

The 205 function windows retain 132,648 of 135,800 raw equal bytes.
The 38 removal windows retain 24,786 of 25,060. All four rejected trials
remain negative. No changes to reference binding, masks, byte registrations
or acceptance gates.
