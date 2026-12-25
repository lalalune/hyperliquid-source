# RE-002 #11363 Data Objects from Wave C Harness and hl-node Builds (Node #115)

Target: Linux x86-64 Node #115 (artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Method

Applies RE-002-node115-data-objects-rerun/rerun.py, register.py, and verify.py unchanged (PREFIX=node115-dobj6-) across 109 compiled rustc 1.95.0 object captures (hl-node release build + extracted .rlib/.a objects, vendor-loc-probe-2, Wave C extra-serde / vaults / harnesses, and rela-v2/rela-v4 builds). Every kept object satisfies all four data-objects-rerun qualification rules (exact bytes, exact R_X86_64_RELATIVE slot alignment & target qualification, reachable from registered .text code, and disjoint from all existing data windows).

## Results

- Net-new data objects: **275** objects (**9,137 B**) across **18** per-component shards (*-data-objects-harnesses-w2.json)
- data.bin SHA-256: acc2db778dda2b05a0320562f1a1dbbae2bff3054de1a4d1911580afd57973e0
- Verification output: OK {"objects": 275, "bytes": 9137, "slots": 84, "operands": 248, "got": 0, "pointers": 27, "tables": 11, "cells": 815} / controls refused 7 of 7

## Verification

```bash
python3 -O -B research/work-items/RE-002-i11363-data-objects-harnesses-w2/verify.py
python3 -O -B -m unittest tests.test_i11363_data_objects_harnesses_w2_115
```
