# RE-010 #3919: registry add 0x369a3d0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`.

Question: which source gives the complete FDE [0x369a3d0,0x369a47f), 175 bytes? The earlier candidate
([RE-008-p15-exchange-registry-add](../RE-008-p15-exchange-registry-add/)) had the length but 29 other bytes, all from one
address computed five instructions too early.

[Registry::add_entry](harness/add.rs) gives it: 175 bytes, every difference inside a relocation field ([offline.log](offline.log)).

## What the source had to say

* The entry is flat: record, account, id, address. The id, the address and the account are bound in this order before the first
  insertion, then `by_id.insert(id, entry.record)` and `by_address.insert(address, account)`.
* Binding the account is what the candidate lacked: its address is then computed after the copy of the address.
* Several spellings with the account bound last give these bytes (a tuple, a nested entry), so the exact spelling is open.
* 4 to 64 codegen units give the same body (measured with 4, 16 and 64). With one unit the maps are laid out for this caller
  alone and the body has 128 bytes.

## Observations

* The registry has two maps: +0x58, id to a 176-byte record without a drop, and +0x88, 20-byte address to a 56-byte account
  that has one. The old record is discarded; the old account is returned.
* The entry holds the record at 0, the account at +0xb0, the id at +0xe8 and the address at +0xf0.

## Operands

`verify.py` follows every field into the node ([offline.log](offline.log)). Both `L1Map::insert` bodies (0x3ce15b0, 0x3ce3400,
matched elsewhere) are **stand-ins** here: only the interface is modelled. The account is a placeholder with a small-or-large map;
the log says whether its drop is equal.

Names are ours. No gate changes.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-registry-add-369a3d0
sh $d/build.sh work/add
python3 -B $d/verify.py --objects work/add
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_registry_add_369a3d0_115.py
```

Needs rustc 1.95.0 and pyelftools; no registry crates. No node code is run.
