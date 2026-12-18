# RE-001 #3929 · Four-limb multiplication on the spot transfer path

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 99ca2fd2521cdbeeffff3d349a47e718039ef603.
One empty-attribution S3 ledger entry, index 39064. Static comparison.
The allocation follows the action-dispatch callers. All credit is for
the vendored-crates dependency.

## Evidence

ELF VAs, exclusive ends. The direct call sites 0x283caf6 and 0x2c005d7
from the [SystemSpotSend and SpotSend paths](../RE-010-node115-transfer-handlers/)
reach 0x2bfd360. Its LEA at 0x2bfef8a selects the Location for
l1/src/spot_meta.rs line 119 column 33. A .text E8 scan followed by
decoding from FDE start finds only that calling function for 0x2ccddc0.
The three sites are 0x2bfedf8, 0x2bfee62 and 0x2bfef39.

The path starting at 0x2bfed61 initializes a four-limb 10 at rsp+0x2b0,
a four-limb 1 from 0x457d20 at rsp+0x3c0 and DL to 10. The loop tests
the low bit of R15B before the first multiply, always squares the base
at the second and shifts R15 right at 0x2bfee92. Both calls use the
result at rsp+0xa0 and OR the byte at +0xc0 into overflow state.
The third product takes a zero-extended qword and the accumulated
value, then tests +0xc0. This supports exponentiation by squaring
and decimal scaling on that path. Other entries into the loop can
supply a different exponent. No business units are inferred.

## Implementation and comparison

[check.py](check.py) reuses the MIT
[RE-010 price.rs projection](../RE-010-node115-evm-action-product/price.rs)
and its object reader. The multiply uses vendored ruint 1.21.1 addmul
on a zero accumulator. The harness uses the precompile crate's locked
dependencies, rustc 1.95.0, -O, overflow checks, 16 CGUs and ThinLTO.
Two fresh rustc builds agree. The complete 0x2ccddc0..0x2cce227
FDE and STT_FUNC have 1,115/1,127 raw bytes and 1,115/1,115 bytes
outside three four-byte RELA fields equal. One qualified function,
zero raw-identical or unmatched. The CIE and FDE programs compare
equal with no LSDA. No vtable edge observed.

At +0x451 and +0x458 PC32 binds to `mid > len` at 0x60ebf1 and a
Location at 0x644ee20. The latter points via RELATIVE to 0x442c71,
ending in ruint/src/algorithms/mul.rs, line 73 column 24. Source
prefixes differ. GOTPCREL +0x463 uses 0x64df6b8 for panic_fmt at
0x1680e80. All addends are -4. Placing the three operands gives
complete equality. Using the 0x15511c0 EVM instance's bindings fails.
Only the new FDE is counted, once for all three calls. A low-bit flip
per byte and both one-byte extent changes fail. [comparison.json](comparison.json)
retains the fields, caller bytes, input hashes and unwind records.

## Reproduce

From the repository root, Python 3.12, Capstone 5 and pyelftools.
Only independent Rust tests and build tools run.

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-residual-spot-product
base=research/work-items/RE-010-node115-evm-action-product
python3 "$p/check.py" | diff -u "$p/offline.log" -
deps=work/RE-010-node115-evm-action-product/release/deps
rustc +1.95.0 --edition=2021 --test "$base/price.rs" -Ldependency="$deps" --extern ruint="$(echo "$deps"/libruint-*.rlib)" -o work/i59product-test
work/i59product-test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `python3 "$p/check.py" --register` then `make catalogue` to regenerate.

## Results and limitations

The Rust controls check zero, maximum, carry, overflow and 65,536
single-bit pairs. The captured node was never run. Original crate
version, panic implementation, indirect callers, full transfer semantics
and ELF layout remain open. No gate change. Next trace DL on the
alternate edge at 0x2bfed1e and the overflow exits from the loop.
