# RE-012 #11361 · Touched-set promotion through a full internal node

Linux x86-64 node #115, exchange / action-dispatch / info-api.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0f3a7b7e5577779fee6ce292ffd071ab4921b04c. Change types: non-ui.

## Evidence

Proof of change: [sibling-http](../sibling-http/) stopped at a parent
with space. [Raw offline log](cascade.log) follows the reserve debit
through ELF VA 0x3709013 into FDE [0x3506430,0x3506dca). With eleven
separators, 0x35066d5 falls through to rank tests at 0x35066db,
0x35066f0 and 0x35066f6. The allocator requests 232, 328 and 328
bytes for a leaf, internal sibling (0x3506735) and new root.
The copies at 0x35067b8 and 0x3506820 transfer the following suffix
before placing the incoming separator. Indices are zero-based.

| Split child | Old separator raised | Key bytes | Pointer bytes | Incoming side |
|---|---|---|---|---|
| 0–4 | 4 | 120 | 56 | left |
| 5 | 5 | 100 | 48 | left |
| 6 | 5 | 100 | 48 | right |
| 7–11 | 6 | 80 | 40 | right |

At 0x3506842 and 0x3506845 each copied child gets a new parent
and local ordinal. Further overlapping shifts use 0x35068c9 and
0x3506903. Move triples record source and destination relative to the
hot leaf, then length. The checker predicts those spans separately
from the final in-order partition and checks each comparison address.

## Implementation and comparison

Test results: 12 positions × eight fixtures, 192 reserve attempts,
96 exact offline Rust userRateLimit responses. Start with 83 keys,
including one full leaf. A successful debit inserts 43. The following
credit finds 70 in an internal node below the new root. The second
attempt must allocate nothing. On first refusal the original height
and keys survive. Negative key labels encode ordered byte strings
below key zero, with the same two user addresses in every case.
Mutations to the internal allocation size, copied edge ordinal and
shifted edge ordinal are checked separately.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, GNU readelf 2.42 and cached Rust/Cargo 1.95.0 release dependencies.

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields/cascade-http
python3 -B "$p/cascade.py" | diff -u "$p/cascade.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Static interpretation reuses the sibling fixture with height-aware
lookup and new copy expectations. Same synthetic allocator, comparison,
copy, clock and cleanup assumptions. Visited instructions only. No
compiled window, masks, registration, synchronized run or gate claimed.
Next test a leaf split into a full internal child with a nonfull
grandparent, where propagation should stop without root allocation.
