# RE-001 #3925 · Lower vaults bracket attribution

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5314014a39a990d727d798ec75f5d1102739ea9f. MIT. Static only.

## Question and result

The [mapped inventory](../RE-001-node115-vaults-mapped-inventory/inventory.tsv)
has two bracket leads below 0x3800000. The 836-byte lead at 0x366b500
already has a [SubAccount comparison](../RE-007-node115-vaults-identity-batch-8/records.json).
The other 313 bytes, ELF VA [0x293cfd0, 0x293d109), should be excluded
from Vault serializer estimates. No registration or ownership assignment
is made. The [older residual ledger](../RE-001-node115-fde-residual-ledger/residual.tsv)
uses a different snapshot. Its subaccount rename lead 0x366b0d0 still
needs a byte match.

## Evidence

All three adjacent FDEs have one direct call each in a full .text E8/E9
scan. Complete Capstone decodes of the callers confirm the sites.
The outer calls are 0x28b9c41 and 0x28ba0e8 in the two Vault parents
identified in [field serializers](../RE-001-i3925-vaults-vault-field-serializers/README.md).
The middle call is 0x292728f in 0x2927020. That parent supplies spec,
spots, deploy_time and deploy_gas_wei to the same writer at 0x25e8750
as the middle routine's 12-byte evm_contract key. Two independent
[Serde arrays](../RE-001-node115-serde-name-arrays/arrays.tsv)
at 0x6440998 and 0x6476928 place these keys in the same order. This
supports a spot deployment record. Indirect callers and the original
type name remain unknown.

The interpreter follows the Vault text visitor 0x28606a0, including
the length switch at 0x28606be. All 13 spot keys return tag 9 and
selector 13 (Ignore). The neighboring keys relationship and s return
selectors 10 and 12. The verifier rejects substituting relationship
(same length), deploy_gas_token or full_name at the middle site.
Two clean Rust builds check the TSV against text and byte visitors.
Only the text selector is interpreted here. No compiled identity,
complete denominator or gate change is claimed.

## Replay

Python 3.12.3, Capstone 5.0.7, Rust 1.95.0. From the repository root:

```sh
p=research/work-items/RE-001-i3925-vaults-lower-bracket
python3 -Bu "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-vaults-field-visitors/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) trims local paths. For future Vault comparisons,
use the two parent call lists rather than assigning a contiguous run of
field serializers.
