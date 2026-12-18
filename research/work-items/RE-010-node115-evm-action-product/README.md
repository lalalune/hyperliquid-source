# RE-010 #3924 · Four-limb product under the EVM action

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-dispatch allocation, vendored-crates dependency. Reference
c7571fdad1. Static ELF virtual addresses, exclusive ends.

## Evidence

The three EVM raw transaction handlers clear 24 bytes starting at
RSP+0xb8 and put one qword at RSP+0xb0. They pass that zero-extended
operand to the product at handler offset +0xa2e. The product output
at RSP+0x130 goes to the [registered four-limb addition](../RE-002-node115-ruint-add-link/README.md)
at +0xa67. [census.json](census.json) records the bytes at each call.

| Handler | Product | Following addition |
| --- | --- | --- |
| 0x2a1dd50 | 0x29b07e0 | 0x29fc880 |
| 0x4fb8990 | 0x4f0dfb0 | 0x4fb12f0 |
| 0x4fb7b60 | 0x4f0dfb0 | 0x4fb12f0 |

Both product bodies call 0x15511c0 at +0x45 with copies of the
operands. When the byte at temporary +32 is nonzero, they call the
same function again at +0x5c with the originals. Either clear flag
reaches +0x73 and loads the result. Two set flags select all ones.
The store at +0x6c writes the upper half and the shared store at +0x82
writes the lower half. This implements saturating multiplication.
The source name `price` is tentative. The reason for retrying and the
business units of both inputs remain open.

### Reachability of the retry

[inputs.py](inputs.py) checks 34 instructions in each handler from
+0x998 through the addition, following both arms at +0x9be. The value
in RAX OR the qword at RSP+0x1a8 selects the first factor from RSP+0x1e0
when zero and +0x1f0 otherwise. Both arms load two qwords and store
a zero vector for the upper half. The second factor is one qword
with the remaining three cleared. Their maximum product is
(2^128 − 1) × (2^64 − 1) < 2^192. Therefore the multiplication retry
is unreachable along these paths for the reconstructed arithmetic.
This does not bound the subsequent addition. At +0xa53 the OR of
the qwords at +0x1a0 and +0x1a8 selects the addend at +0x1f0 for
zero and +0x1b0 otherwise. [inputs.log](inputs.log) includes the raw
spans and results of twelve instruction mutations. This is a local
path argument. Indirect entries into the middle are outside scope.

## Implementation and comparison

[price.rs](price.rs) uses the licensed vendored ruint 1.21.1
[generic addmul](../../../src/node115-l1-block-number-precompile/vendor/ruint-1.21.1/src/algorithms/mul.rs)
on four little-endian limbs and a zero accumulator. Upstream licensing
is unchanged. The small-array specialization in this version's Uint
API produced a 372-byte inline trial. Generic addmul instead trims
zero limbs like the target. Separate match temporaries gave a 154-byte
caller. Reusing one result and returning immediately on each success
produced the shared target control flow.

| Complete FDE | Raw equal | Equal outside fields | Four-byte field offsets |
| --- | --- | --- | --- |
| 0x15511c0..0x1551627 | 1115/1127 | 1115/1115 | 0x451 0x458 0x463 |
| 0x29b07e0..0x29b0873 | 139/147 | 139/139 | 0x46 0x5d |
| 0x4f0dfb0..0x4f0e043 | 139/147 | 139/139 | 0x46 0x5d |

Three relocation-qualified dependency windows, zero raw-identical and
zero unmatched in this set. [bodies.bin](bodies.bin) stores the two
unplaced compiler sections once. The multiply helper counts once for
all four calls. Both PLT32 fields in each caller name the helper's
section. Every text relocation has addend -4. PC32 fields point at
the nine bytes `mid > len` at 0x466fff and a Location at 0x63fde38.
Its RELATIVE pointer resolves to 0x442c71. Both objects cite
`src/algorithms/mul.rs` line 73 column 24. The target path is 65 bytes
with a different prefix. The compiler path is 41 bytes. The comparison
retains the target path hash and excludes path identity. GOTPCREL
0x463 resolves through 0x64df6b8 to 0x1680e80 for the panic call.
Normalized CIE and CFA bytes agree, with no LSDA or personality.
The panic body, layout of caller data, final pointer placement and
original version are unresolved. No new caller-handler, addition,
vtable, first-party or acceptance credit.

## Reproduce

Run from the root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33
and rustc 1.95.0. The verifier uses the existing precompile lockfile
offline. It builds the two Rust sections twice, checks all seven
operand destinations and rejects 1,421 single-byte changes and six
wrong extents. Rust tests cover zero, maximum, carry and all 65,536
pairs of single bits against independently computed powers of two.
Only the Rust tests run. No captured binary runs.

```sh
p=research/work-items/RE-010-node115-evm-action-product
python3 -B "$p/census.py" >work/product-repeat.log
cmp work/product-repeat.log "$p/offline.log"
python3 -B "$p/inputs.py" >work/input-repeat.log
cmp work/input-repeat.log "$p/inputs.log"
deps=work/RE-010-node115-evm-action-product/release/deps
rustc +1.95.0 --edition=2021 --test "$p/price.rs" -Ldependency="$deps" --extern ruint="$(echo "$deps"/libruint-*.rlib)" -o work/product-test
work/product-test
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use `python3 -B "$p/census.py" --write >"$p/offline.log"` to regenerate.
Next resolve the upstream variant table at +0x93e and trace the
source of the addend for each tag.
