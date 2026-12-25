# RE-001 #3925 · Place six #115 vault sequence visitors without a mask

Scope is the six existing vault windows in
\`research/byte-windows/dep-vendored-crates-06.json\`. Target is the Linux
x86-64 #115 ELF, SHA-256
\`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301\`.
The comparison base is \`2dcdda41af4ee4f4c55ef76c163a98081b025f36\`.
Only static ELF reads and independently compiled Rust evidence are used.

The [visitor proof](../RE-001-i3925-vaults-u8-visitor-bindings/README.md)
resolves all 57 PC-relative operands from disjoint witnesses. This replay
zeros all six function bodies together, uses that pinned predictor on the
original serde_core objects, then freezes the predicted bodies in address
order. Only then does it read the registered prior candidates and compare
against the target bytes. Each prior relocation record must belong to its
exact source digest, offset and FDE. A later registration can keep the
complete prior row under \`prior_candidate\`, including its own earlier
history. The output file is built solely from the frozen predictions.

| Whole #115 FDE | Prior raw match | New raw match |
| --- | ---: | ---: |
| 0x17fdca0 | 184 / 219 | 219 / 219 |
| 0x184e180 | 211 / 248 | 248 / 248 |
| 0x2f81d60 | 183 / 219 | 219 / 219 |
| 0x2fd4b40 | 233 / 248 | 248 / 248 |
| 0x47d4bf0 | 208 / 219 | 219 / 219 |
| 0x48257c0 | 234 / 248 | 248 / 248 |
| Total | 1,253 / 1,401 | 1,401 / 1,401 |

The original objects differ in 220 bytes. Three had already been partly
placed, so this resolves **148** remaining differing bytes. The compared
extent stays at 1,401. There are six raw-equal, zero normalized-only and
zero unmatched functions in this selection. All 57 single-bit operand
changes and three alternate amount-type choices fail the unmasked check.
No component gate changes follow. Separate proof is still needed for the
called helper bodies, their own data and the rest of the vault readers.

## Reproduce

Run from the repository root with Python 3.12, pyelftools 0.33 and
Capstone 5.0.7. The Linux target is never executed.

    p=research/work-items/RE-001-i3925-vaults-u8-placed
    python3 -O -B "$p/verify.py" >work/visitor-placement.log
    cmp "$p/offline.log" work/visitor-placement.log
    (cd "$p" && shasum -a 256 -c MANIFEST.sha256)

The default command checks both saved products. \`--write\` reconstructs
\`placed.bin\` and \`records.json\`. \`--register\` replaces only the six IDs
and pins both products. Run \`make catalogue\` after registration.
\`offline.log\` is the non-UI replay log. The records retain raw differences,
the original mask results, destinations and wrong-type controls.
