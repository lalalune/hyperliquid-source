# JSON exponent decoding on the #115 reader

RE-019 storage, node #115 Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. The [JSON tail packet](../RE-019-json-number-tail-115/README.md) stops after passing the accumulated integer and signed fraction scale to an opaque exponent callback. A loader using its model could observe the call but could not recover the resulting number or cursor.

The integer tail calls 0x3ef2820 at 0x3ef2134 with zero scale. The fraction tail at 0x3ef2281 supplies the negative number of retained decimal places. Both paths translate the callee's error to outer tag 3. The model's new `resolve_exponent=True` option resolves both calls; the existing default preserves the scoped experiment in #6062.

The callee consumes the e/E marker and optional sign. EOF at this point produces code 5. A non-digit in the first position produces code 13 *after consuming the byte*. A delimiter after valid digits is left for the caller. The magnitude is bounded by 2,147,483,647. The callee saturates addition or subtraction against the supplied signed scale, converts the unsigned significand to binary64, then scales using its power-of-ten table. Negative scales below −308 divide by 1e308 in stages. A positive unrepresentable nonzero result produces code 14. Zero retains the input sign. Signed exponent overflow has its own branch: the digit that crosses the limit is consumed, a positive exponent and nonzero coefficient return an error immediately, and otherwise the remaining digits are consumed and signed zero is returned. The cold target is 0x5c525c0, recovered through the relative relocation at 0x64e1348.

The native magnitude checks at `0x3ef28c4..0x3ef28de` branch to the cold handler before the signed-scale arithmetic at `0x3ef291c` and `0x3ef292e`. Thus an opposite, extreme scale can cancel an accepted magnitude of 2,147,483,647. It cannot rescue the next magnitude, 2,147,483,648. A positive written exponent still fails after the crossing digit for a nonzero significand, whereas a negative written exponent drains the remaining digits and preserves the sign of zero. The normal callers supply zero or a nonpositive retained-fraction scale.

To reproduce from the root with Python and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-019-node115-json-scientific-exponent/verify.py
python3 -B -m unittest tests.test_re19_exponent
python3 -B research/work-items/RE-019-node115-json-scientific-exponent/compare.py
```

The [offline comparison](offline-log.txt) records both modes on the same input, independent signed/unsigned value checks and cursor controls. The previous fixture's deterministic error-pointer token remains a stand-in. The code, cursor and success payload are the meaningful outputs. The long-significand callback, native error allocation and whole state-loader dispatch are outside this claim. No captured node runs.
