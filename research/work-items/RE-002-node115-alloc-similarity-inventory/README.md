# RE-002: which unmatched functions look like Rust alloc code?

- Component: rust-alloc dependency code. Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim status: observation for the counts, inference for every owner. No window, owner or gate changes.

## Question

The rust-alloc work list holds 1,793 functions that were assigned by address. Address and callers are weak evidence of an
owner ([earlier test](../RE-001-node115-fde-component-ownership/README.md)). Does the code itself say more?

## Method

[inventory.py](inventory.py) decodes all 135,313 .text unwind ranges and turns each into a set of 4-grams of mnemonic and
operand kinds. Registers, immediates and addresses are ignored. The most similar registered body, by IDF-weighted cosine,
lends its owner. The hold-out does the same for every registered body, leaving out itself and all bodies with the same
token sequence.

## Result

Registry snapshot: main at b3b10d3320 with the owner corrections of RE-002-node115-alloc-owner-corrections applied.
 112,717 functions registered, 22,582 untouched by any window.

| Cosine from | Held-out bodies named alloc, correct | Alloc bodies named something else | Open functions named alloc | Bytes | Of the work list |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 39 of 128 (30%) | 107 of 4,297 | 215 | 308,092 | 77 of 140 |
| 0.2 | 73 of 106 (69%) | 32 of 2,409 | 201 | 177,603 | 115 of 202 |
| 0.3 | 257 of 320 (80%) | 41 of 3,157 | 206 | 185,378 | 147 of 224 |
| 0.4 | 255 of 309 (83%) | 48 of 6,239 | 260 | 294,139 | 197 of 253 |
| 0.5 | 444 of 502 (88%) | 57 of 5,489 | 221 | 277,454 | 181 of 213 |
| 0.6 | 1,069 of 1,196 (89%) | 138 of 9,640 | 202 | 186,162 | 149 of 174 |
| 0.7 | 1,652 of 1,769 (93%) | 281 of 27,391 | 190 | 146,021 | 118 of 145 |
| 0.8 | 1,527 of 1,723 (89%) | 363 of 22,832 | 144 | 115,163 | 117 of 129 |
| 0.9 | 2,765 of 3,178 (87%) | 177 of 20,178 | 390 | 183,672 | 266 of 307 |

- Over all bands the rule is right for 8,081 of 9,231 held-out bodies it names alloc (88%), and misses 1,244 alloc bodies.
- It names 2,029 open functions (1,873,684 bytes) as alloc. 1,367 are in the work list and 662 are not.
- 420 of the 1,787 open functions in the work list look more like something else.
- Below 0.2 the answer is wrong more often than right.

[candidates.tsv](candidates.tsv) has every function of the work list that is still open and every open function named alloc, with the
nearest registered window. That window's packet is the place to start a match.

## Limits

- This is not a denominator, and total_function_windows stays null. 9,328 functions (5,902,433 bytes) are registered as
  rust-alloc. How many of the open ones belong there is not known.
- Registered bodies are not a random sample. They were matched in batches of similar functions, so near copies remain in
  the hold-out and its precision is probably too high for the open functions.
- Registered owners are judgements too. Some code is identical in core and alloc, for example Debug for a slice and for a Vec.
- A first-party function that inlines alloc code can look like alloc.

## Reproduce

    python3 research/work-items/RE-002-node115-alloc-similarity-inventory/inventory.py
    python3 -m unittest tests.test_alloc_similarity_inventory_115

Needs Capstone 5 and NumPy. The registry grows, so a later run gives other counts; --write replaces the snapshot.
[offline.log](offline.log) is the raw output behind the table.
