# RE-012 #11361 · Existing siblings after a touched-set split

Linux x86-64 node #115, exchange / action-dispatch / info-api.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bdc20a8ecc57c6a11e44d07d4f9bc59403ee9ea2. Change types: non-ui.

## Evidence

Proof of change: [promote-http](../promote-http/) ended at root creation.
[Raw offline log](sibling.log) follows the call at ELF VA 0x3709013
into FDE [0x3506430,0x3506dca). At 0x35066bd the old child ordinal
is read from +228. Parent length at +230 below 11 takes 0x35066d5
to 0x3506ae5. The parent stays in place. Only a 232-byte leaf is
allocated. After copying five upper keys, a nonempty suffix of m
separators moves 20m bytes by +20 at 0x3506b2c. The m pointers AFTER
the original child move 8m bytes by +8 at 0x3506b60. The new sibling
takes the next edge. The scalar store 0x3506bdb and four stores at
0x3506c0b..0x3506c4a repair child ordinals. Move tuples give source
and destination relative to the hot leaf, then byte count.

## Implementation and comparison

Test results: 72/72 exact offline Rust userRateLimit replies after
144/144 reserve attempts. Parents with one separator exercise either
edge. Ten separators exercise edges 0 through 6, including ten shifted
siblings. Each starts with 38..42 and 70..75 in the selected leaf.
Inserting payer 43 promotes recipient 70. The checker reconstructs
each comparison sequence by lower bound, checks every edge, key,
parent and ordinal after both attempts and retains the prior cash,
credit and projection checks. Refusal leaves the structure unchanged.
Three independent displacement changes from +228 to +226 in the
interpreted stores fail the ordinal check, including both loop forms.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
GNU readelf 2.42, Rust/Cargo 1.95.0 with cached release dependencies.

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields/sibling-http
python3 -B "$p/sibling.py" | diff -u "$p/sibling.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Static interpretation inherits [split-http](../split-http/) fixtures,
clock and cleanup assumptions. Synthetic allocation, unsigned byte
comparisons and snapshot copies model imports. Only visited instructions
are listed. No compiled identity, masks, registration or gate claimed.
Next check whether a full parent redistributes child back-references
on promotion to height two.
