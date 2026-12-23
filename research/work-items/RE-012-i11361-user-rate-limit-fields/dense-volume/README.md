# RE-012 #11361 · Dense volume maps feeding userRateLimit

Info-api and fees, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `34e88a1991f14aa8c2c6769787d6b10488a7e9d4`.
Static readback from constructed tables.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0

```sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/dense-volume
python3 -B "$d/dense.py" | diff -u "$d/dense.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: 96/96 Rust fold pairs and budgets, 288/288 hash results and
row pointers, four rejected in-memory mutations.

Proof of change: [volume-rows](../volume-rows) stopped at length one.
Here 0x2a8b0fc and 0x2b91a36 call 0x4716be0, while 0x2a8b204 calls
0x4716cc0. Both call 0x4717440 with map +56/+64 and a 20-byte key.
The observed return agrees with Rust DefaultHasher.write on those bytes
for zero seeds. The probes at 0x3ee6740 and 0x3ee69c0 select a 16-byte
group by masked low bits, compare the upper seven bits, then read an
index at control base minus eight times (bucket + 1). They compare the
key at row +128 or +88. The getters recover the row with stride 152 or
112. Suffix 83 misses both after crossing groups in all three calls.

Runtime logs: [dense.log](dense.log) records suffix, Rust hash, target
pair, budget hex, additional perp and spot group counts, and returned
pointers in call order. ELF VA FDE bounds, visited instructions with raw
bytes, relative slots and rejected changes follow.

## Implementation and comparison

[dense.py](dense.py) compiles unchanged volume_fold.rs with a temporary
standard-library driver, edition 2021, -O and checked overflow. Keys
share bytes 0 through 18, then vary the last byte. Spot rows use suffixes
0..55 ascending and perp 71..16 descending, each in 64 buckets. Rust
uses independent logical maps and sums the additional venue value. Compare
all 44 bytes with fixed singleton usage 142/100, timestamp (1,2,3).
No normalization or binary identity claim.

## Results and limitations

Only the read paths were interpreted. Synthetic table placement, initialized
defaults and the caller arithmetic in the probe are fixture assumptions.
No insertion, persisted state, live synchronization or full ELF claim.
No new registration or gate. Next check the usage map at exchange+0x14d8
with distinct membership through the HTTP serializer.
