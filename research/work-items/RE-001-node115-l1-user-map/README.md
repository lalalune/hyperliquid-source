# RE-001 #3929 · Typed VaultUserState pair writers

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Static analysis. Source reference a8951b7625 with
the RE-001-node115-l1-user-state packet. No new windows or gate request.

## Evidence

The [pair inventory](../RE-002-i3929-json-collect-seq-p10/README.md)
used H160 and a six-word W payload. These two caller FDEs have identical
unplaced bytes. The value type matters to the owner even though a
substitution can leave every caller instruction unchanged.

| Pair writer | Raw | Outside relocations | Tree step | Key writer | Value writer |
|---|---|---|---|---|---|
| 0x4610af0..0x461124e | 1790/1886 | 1790/1790 | 0x37c2a90 | 0x3ee7590 | 0x44a7170 |
| 0x5061db0..0x506250e | 1807/1886 | 1790/1790 | 0x5138f90 | 0x4e1c140 | 0x4d7f660 |

In [joint.json](joint.json), the relocation at +1006 in each caller
names the exact Rust symbol selected for the [four-field pretty
writer](../RE-001-node115-l1-user-state/README.md) in that same build.
The E8 instructions at 0x4610edd and 0x506219d lead to the respective
755-byte bodies. Changing the operand to the other twin passes masked
text comparison and fails this address pairing. The earlier W probe is
a type control. The two distinct callers remain vendored crates, both
payload derives stay under vaults, and the tree steps belong to alloc.
This adds no rows to the 200 typed candidates.

## Comparison

[build.sh](build.sh) combines the two MIT probes. Keep other map
specializations to test the shared generic helpers. Use the serde_json
1.0.152 inline choices of the user-state packet, inline the iterator
wrapper and inline the decimal writer of vendored itoa 1.0.11, replacing
1.0.19 in the scratch manifest and lock. The earlier
[integer writer](../RE-002-node115-json-vec-integers-link/README.md)
used the same itoa release. These probe choices are inferred.
No upstream files are modified. Licenses remain with the sources.

Two clean builds agree on raw bodies, masks, comparisons and recorded
destinations. Mask exactly four bytes per compiler relocation, 24 per
map and 23 per value. The verifier checks every caller destination
against the pinned pair evidence and the compiler relocation kind,
width and -4 addend. It compares both caller and writer unwind records.
Symbol disambiguators follow the user-state verifier. Anonymous labels
in helper reports also omit their local indices, which changed for
collect_str between builds. No instructions are changed.

Both 556-byte tree steps at +342 compare outside relocations. With
the original out-of-line probe wrapper the build emitted five-byte
tail jumps instead. The key writers at +821 are 155 vs 260 bytes.
[helpers.tsv](helpers.tsv) shows 12 of the 14 distinct value callees
matching outside relocations, up from six in the earlier build.
Both signed writers now have 474 bytes with 438 of 438 outside
relocations equal. The remaining collect_str bodies at 0x4592eb0
and 0x4fcd720 have 306 vs 323 and 316 bytes respectively. The type
names, path prefixes, deeper helper operands and whole-ELF placement
remain open. Next test the out-of-line to_hex_raw boundary of the
[hex packet](../RE-008-node115-consensus-number-fields/README.md)
for both 260-byte key serializers.

## Replay

From repository root on Linux x86-64, rustc 1.95.0, ThinLTO and
overflow checks, four binary codegen units, Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. Neither node nor probe executes.

```sh
p=research/work-items/RE-001-node115-l1-user-map
bash "$p/build.sh"
python3 "$p/joint.py" >work/joint.log
cmp "$p/offline.log" work/joint.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check reproduce
```
