# Relocation owners in the EVM and Exchange replays

RE-011 #3918 and RE-010 #3919, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 4fca572c9017a906de9b19cf56c8e11fc3092b0a a census citation can
differ from the pinned file holding a relocation list. In particular,
the readers use a groups array absent from the cited census. Looking
up a pointer in the citation either fails with KeyError or selects
a different record with a compatible array index. Both placement
passes now read owner metadata from the same file as the relocation
fields. The census citation still determines eligibility.

The independent static check walks the two sets of candidates with
distinct citation and relocation paths. It verifies the original source
slice and file hashes, relocation owner hash, target hash, exact FDE,
non-overlapping four-byte field bounds and all unmasked bytes. It
checks rejection of one changed byte outside the fields per distinct
body. These are candidate counts before the component and address
filters. Some candidates occur in both sets. The replay does not
establish new callee identities or grant coverage.

Run at repository root with Capstone available.

```sh
x=research/work-items/RE-011-i3918-evm-remaining-relocations
y=research/work-items/RE-010-i3919-exchange-remaining-relocations
python3 -B "$x/relocation-owners/replay.py" "$x" "$y"
python3 -B -m unittest -v tests/test_evm_i3918_remaining_relocations_115.py
python3 -B -m unittest -v tests/test_exchange_i3919_remaining_relocations_115.py
```

The two original test suites reproduced the saved outputs for 58
and 103 placements by window, including 208 and 278 fields respectively.
Their shift, bit-flip, reversibility and second-pass checks remain in force.
