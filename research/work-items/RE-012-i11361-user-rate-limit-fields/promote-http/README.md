# RE-012 #11361 · Twelfth touched key and separator readback

Linux x86-64 node #115, action-dispatch / exchange / info-api.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0de62dd2b69c29d8875d113cab697182cee43878. Change types: non-ui.

## Evidence

Proof of change: [shift-http](../shift-http/) stopped at eleven keys.
[Offline log](promote.log) records visited bytes at ELF VAs and FDE limits.
The debit or credit enters 0x3709013 with a full leaf. In
0x3506430..0x3506dca the 0x3506455 branch reaches rank selection at
0x35064d3. For zero-based insertion ranks 0–4, 5–6 and 7–11, respectively,
the old separator index is 4, 5 and 6. At ranks 5 and 6 the new key goes
to opposite sides of the same old index. The allocator calls at 0x3506537
and 0x3506a28 request 232 and 328 bytes. The copy at 0x35065ba moves
120, 100 or 80 key bytes into the new leaf. Root child pointers are at
+232 and +240. Each child carries the parent at +0 and ordinal at +228.

## Implementation and comparison

Test results: 12 ranks × eight fixtures, 192/192 reserve attempts,
96/96 exact offline Rust userRateLimit bodies. Payer 43 is new except
at rank 11 where beneficiary 70 is new. Rank 5 promotes 70, so the
credit lookup ends at the root. Every comparison is checked against
an independent ordered scan including the repeated payer credits.
Lookup tokens give key, L/R leaf or P parent, and slot. Move triples
are source and destination relative to the first leaf, then byte count.
Initial refusal leaves the original sequence, height and count unchanged.
Three one-byte mutations rejected for sibling size, root size and
right child ordinal destination. No masks.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, GNU readelf
2.42, rustc/Cargo 1.95.0 and cached offline release dependencies.

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields/promote-http
python3 -B "$p/promote.py" | diff -u "$p/promote.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Static interpretation using [split-http](../split-http/) fixtures,
clock, Once, drop and projection assumptions. Imported compares use
unsigned byte order, copies snapshot source, allocation returns distinct
synthetic addresses. No compiled match, registration or gate claimed.
Next check splitting a child with an existing right sibling, including
the shifted sibling's back-reference.
