# RE-015 #3921 · Position candidate overflow calls on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested source is the four Rust units hashed in offline.log on base
`8bfb832d39260c14121e8cb9d18e0cb0d185b0b3` with this change.

## Evidence

Change types: non-ui

Proof of change: The previous base.rs and lib.rs preserved saturated endpoints while losing all four calls. The new scan_base_with_overflow and scan_with_overflow emit the ordered call sites, including the row index, before continuing. Existing entry points discard events. The crate uses only std. rows.rs projects adjacent bounds from wrapped slots and tree.rs supplies ordered tree entries to that projection. Both remain unchanged. The dependent info-api position/asset.rs still uses the original value-only API.

Runtime logs: [disassembly, xrefs, control and Rust comparison](offline.log) and [crate tests](tests.log).

Test results: Seven unit tests passed. Both Rust builds matched 10,976 cases each for base or stop, returned bit pattern or absence, and event order. Inverting JO to JNO in a copy at 0x2f067fc failed the edge check independently of the digest. Initial make doctor and make verify passed on checkout 5978c354e7 before Boat advanced main. Focused replay follows.

```sh
p=research/work-items/RE-015-node115-part-info-api-03-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/part03-replay.log
cmp "$p/offline.log" work/part03-replay.log
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-risk-candidate-scan/Cargo.toml --target-dir work/part03
```

## Observations

The position call at 0x2c80135 resolves through 0x64e7f28. The scan FDE
[0x2f063f0,0x2f06b22) decodes to 393 instructions with all 44 direct branch
targets on internal instruction boundaries. At 0x2f065d1 it calls the collector
0x2ee49a0. The two following resolved margin operands come from 0x38b54b0
and 0x3beb700, with an intervening lookup. See RE-001-node115-position-risk-candidate-scan
and RE-012-i3921-info-api-reference-placements/position-scan-base for prior value work.

| Arithmetic | JO | Call | Resumption |
|---|---|---|---|
| helper + R8 | 0x2f06648 | 0x2f06a48 | test adjustment sign, then 0x2f06657 if nonnegative |
| subtotal + adjustment | 0x2f06662 | 0x2f06aa2 | 0x2f06668 before empty check |
| base + row word | 0x2f067fc | 0x2f068e9 | subtract held at 0x2f06916, JNO rejoins 0x2f06810 |
| sum − held | 0x2f0680a or fallthrough at 0x2f0691b | 0x2f06926 | 0x2f06810 |

Both base calls use slot 0x64e4ea8 directly. Row calls use RDX loaded at
0x2f06745, reloaded after the first call and saved across the second.
The RELATIVE addend is 0x4524e40. EDI is zero and RSI points at 0x6461608.
On overflowing additions SAR and XOR select MIN for a nonnegative wrapped
sum and MAX otherwise. For subtraction CMP and SETNS add one to MAX for
a nonnegative wrapped difference. Thus a single row can trigger both calls
before any floating bound rejects it.

## Interpretation and limits

The site labels and indices are reconstruction metadata. The oracle computes
OF from operand and wrapped result signs. I/A represent the base additions,
W/H the first row's addition/subtraction and w/h the second's. With quantity
±1, exponent zero and divisor byte one, a zero upper bound rejects every
positive first candidate. The second row has no upper bound. Synthetic
extremes test the helper boundary without asserting upstream reachability.
Diagnostic internals, nonreturning paths and caller integration remain open.
Only independent Rust ran. No captured execution or compiler identity claim.
Catalogue windows cover both margin helpers. The scan and collector starts
remain unregistered leads, with zero new registerable windows or gate changes.

## Preserved input for earlier replays

The original [src/node115-risk-candidate-scan/lib.rs](lib.rs-before.txt) is preserved byte for byte for the
1 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.

## Preserved input for earlier replays

The original [src/node115-risk-candidate-scan/base.rs](base.rs-before.txt) is preserved byte for byte for the
1 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.
