# RE-012 #11361 · Carry destination at the internal pivot boundary

Linux x86-64 node #115, action-dispatch, risk and info-api.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base affb81528968e09393ce51a5bcceab1cb43bc103.

## Evidence

Change types: non-ui

Proof of change: [full-grandparent-http](../full-grandparent-http)
entered the grandparent at edge zero. Moving the active subtree among
eleven 35-key siblings exposes both equalities and the high edge case.
At ELF VA 0x3709013 in [0x3708fc0,0x37090d5) the call into
[0x3506430,0x3506dca) brings separator 60 up to a full grandparent.
Branches at 0x35066f4 and 0x35066f9 distinguish 5 and 6. At 0x350671a
the higher edge loses seven before insertion. The flag tested at
0x350686e selects the destination via cmove at 0x3506870.

| Incoming edge | Old pivot index | Raised key | Carry destination and slot | Key / edge bytes shifted there |
|---:|---:|---:|---|---:|
| 5 | 5 | 190 | retained 5 | 0 / 0 |
| 6 | 5 | 5 | new sibling 0 | 100 / 40 |
| 7 | 6 | 5 | new sibling 0 | 80 / 32 |
| 11 | 6 | -139 | new sibling 4 | 0 / 0 |

Keys are offsets from the unsigned big-endian 20-byte key for zero.
A negative offset borrows into the preceding byte. On both right-side
front insertions the credit search must descend through the new sibling
and its second child. The comparison checks each visited slot, both
split returns, all active keys, links and ordinals.

Runtime logs: [pivots.log](pivots.log) records FDEs, visited instructions,
relocations, planned and actual copies (source and destination relative
to debit leaf, length in bytes), balances, payloads and exact JSON.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, GNU readelf
2.42 and rustc/Cargo 1.95.0. The inherited probe uses locked offline
release info-api and the optimized hl-node reader.

~~~sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/pivot-boundary-http
python3 -B "$d/pivots.py" | diff -u "$d/pivots.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Test results: 32/32 exact Rust bodies for 64 attempts using the same
eight Rust projections at each rank. Refusal leaves 479 keys. Successful
settlement reaches 481, with no further growth on repeat. At edge 7
changing the subtraction to six corrupts keys, clearing the side flag
breaks the upper shift width and moving the pivot to five changes length.
The initial side control expected length but the copy check fires first.

## Results and limitations

Synthetic trees and static interpretation only. Tree roles inferred.
Allocator, copy, comparison, clock, Once and drop modeled. No captured
execution, synchronized state, compiled windows, masks, registry or
gate claim. Next isolate a credit that hits a newly promoted internal
key and check whether the lookup stops before leaf descent.
