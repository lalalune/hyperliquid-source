# RE-001 #3914 · Validator sets mapped to signer sets: 0x3dbb170, 0x3dcded0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Question: what do the two address-set collects 0x451d7f0 and 0x451d490
gather, and from which iterator?

## Result

| FDE | Bytes | Raw equal | Outside 10 fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x3dbb170,0x3dbb392) | 546 | 507 | 506/506 | matched |
| [0x3dcded0,0x3dce0f2) | 546 | 507 | 506/506 | matched, same body |

Both are `Vec<[u8; 20]>` collected from
`validators.iter().filter_map(|v| self.profile(v).map(|p| p.signer).ok())`, the first step of
`BTreeSet::from_iter`. [harness](harness/) is Rust, rustc 1.95.0, opt-level 3, overflow checks,
ThinLTO, 64 codegen units, `-import-instr-limit=75`. [check.py](check.py) compares the complete
FDEs, requires one #115 address per compiled name and the reverse, and that changing one
unmasked byte fails. [offline.log](offline.log) has two builds.

## Observations

* Each function has one caller: 0x451d7f0 (called from eight places) and 0x451d490 (from one, 0x2cbfd10),
  both already registered as `BTreeSet<[u8; 20]>::from_iter`.
* The iterator is 0x50 bytes: a B-tree set iterator of 0x48 bytes over 20-byte keys and one captured pointer.
* The filter 0x3ced0f0 looks the key up in the map at offset 0xd0 of the captured object and
  returns 20 bytes from offset 0x3c of the row. RE-012-node115-agy-runtime-batch1 matches it. A missing row
  makes error 0x95 of the L1 error enum, which is dropped again. So unknown validators are left out silently.
* Both functions call the same filter, set iterator 0x37c5980 and growth function 0x43bd910.

Callees compiled here: the filter 0x3ced0f0, 0x43bd910 and 0x141e264 are equal outside fields. **Not equal:**
the set iterator's `next`, 502 B here against 534 B. #115 also returns a pointer to the (empty) value; the
instructions for it are gone here because no user reads it. RE-002-node115-wave20-mono-link matches it.

## Limits

* The import limit is a build setting we searched: 70, 75 and 80 give the node's body, 90 and more
  import `next` and inline it in the loop (1,085 B). RE-001-signature-tracker-conflicts-57c9430 needs 75 too.
  Whether the node was built with a lower limit, or has one more call level that lowers it, is not known.
* The names Staking, profile and signer are ours. The error enum is a stand-in with the same drop behaviour.
* Unwind data is not compared.

## Replay

From the repository root, with fresh directories. Static comparison only; no built program or
node is run. Needs pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-validator-signer-sets-3dbb170/check.py
python3 -B research/work-items/RE-001-validator-signer-sets-3dbb170/check.py --rebuild work/signers
```
