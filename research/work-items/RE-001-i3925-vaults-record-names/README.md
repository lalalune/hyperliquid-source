# RE-001 #3925 · Record names at seven #115 vault placements

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2b4168c6752. This compares the seven records singled out in the
[operand review](../RE-001-node115-vaults-operand-content/). The
[earlier typed rebuild](../RE-001-i3925-vaults-enum-readers/) covers a separate set.

| Function | Addresses | Bytes after placement |
| --- | --- | ---: |
| Ownership byte sequence visitor | 0x17fdca0, 0x2f81d60, 0x47d4bf0 | 657/657 |
| ParentVaultState byte sequence visitor | 0x184e180, 0x2fd4b40, 0x48257c0 | 744/744 |
| VaultRelationship compact JSON writer | 0x2ed8c30 | 581/581 |

The registry's generic sequence layouts do not identify either record. The
previous writer candidate was called PortfolioLinkStatus. Its control flow was
compatible with the outer enum. Its name and variant literals were wrong.

The probe uses the [amount types](../RE-001-i3925-vaults-u8-visitor-bindings/)
and [relationship shape](../RE-001-node115-l1-vault-reader/). Ownership uses Ntl,
ParentVaultState uses two UsdcNtl values. A function pointer keeps the shared
invalid_length entry accepting a dynamic Expected. Without this, ThinLTO produced
205 and 234 bytes instead of 219 and 248. The pointer is a build choice.

For the visitors, follow the Rust object's absolute pointer to the length error
text and verify the exact record spelling on both error exits. For the writer,
resolve the object pointers to VaultRelationship and normal, child and parent.
Compare each 40-byte descriptor, including lengths and discriminants 0, 1 and 2,
against #115 and follow its two RELATIVE pointers. Check type and data separately.
Replacing names with equal-sized placeholders could pass a body-only comparison.

The verifier places each compiler-emitted PC32, PLT32 or GOTPCREL field with
the recorded destination minus four minus the field VA. The addresses are
static observations of the target. Each of 72 shifted destinations fails the
whole-body comparison. No masks. Each visitor uses the same object three times.
This does not prove the callees recursively, the precise child container or
the original Rust source. No new registry credit and no gate change.

## Offline evidence

From the repository root, use two empty build directories. Only the Rust
harness is compiled. Neither executable runs. [Log](offline.log) and
[records](records.json) include the comparisons and hashes.

```sh
P=research/work-items/RE-001-i3925-vaults-record-names
for n in 1 2; do
  CARGO_TARGET_DIR="$PWD/work/names-$n" RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build -j2 --manifest-path "$P/harness/Cargo.toml" --release --offline --locked
  python3 -B "$P/verify.py" --build "work/names-$n"
done
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
