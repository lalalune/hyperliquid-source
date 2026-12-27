# RE-001 #3925 · Which mapped functions belong to vaults?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial registry snapshot 2b4168c6752. Router review at 87583466f6c. createVault and distribution moved to exchange on 2026-12-26. Static analysis only.

The [old map](../RE-001-node115-vaults-mapped-inventory/) searched both vault code and nearby
functions. 95 of its 238 FDEs are in the [binary inventory](../RE-001-node115-vaults-binary-inventory/)
and [placement audit](../RE-001-node115-agy-vaults-identity-closure/).
[139 others](registered-elsewhere.tsv) have a registered body in another component or dependency.
The four remaining functions account for all 24,594 bytes of the difference between the
earlier catalogue's 276 functions and the 272 audited then. They are already counted in other inventories.

| Unregistered FDE | Bytes | Basis for keeping it outside vaults |
| --- | ---: | --- |
| 0x5594f60 | 8,961 | Exchange impl_vault.rs 349:74 and 314:67 |
| 0x5598040 | 936 | books.rs 19:47, perp_dex.rs 34:33 and ordinary order placement |
| 0x55988f0 | 8,985 | Exchange impl_vault.rs 349:74 and 314:67 |
| 0x559ac10 | 5,712 | Exchange impl_vault.rs 154:63 |

The three [exchange](../RE-010-node115-exchange-mapped-inventory/) FDEs have R5a
decisions in the binary inventory. The fourth was selected by proximity alone.
It calls placement at 0x58fc770 and flush at 0x593a7a0. The
[order-book closure](../RE-006-node115-orderbook-perp-place-closures/) and
[whole-call comparison](../RE-006-node115-whole-match-call/) independently identify the
operation. The closure still has two non-relocation differences. The
[order-book map](../RE-006-node115-orderbook-mapped-inventory/) includes its entire extent.
This decision does not resolve ownership between order books and exchange.

[records.json](records.json) selects this inventory for the catalogue. The old map and
the other components' denominators remain intact. No new bytes match as a result.
[inventory.tsv](inventory.tsv) includes 174 audited functions absent from the old map
and retains two weak assignments, `0x46dba10` and `0x3694920`: their owner is undecided.

The [router replay](../RE-001-i3925-vaults-router-receivers/) resolves the
three subaccount creation handlers to action-dispatch. It also finds the
selected Vault receiver in the three distribution callers. They were leads
here (8,649 bytes, no window). [Their state argument](../RE-001-i3925-vaults-handler-owners/)
is that of Exchange and they use it after the vault call, so they and the three
createVault handlers (5,382 bytes) belong to exchange. The [seven library bodies](../RE-001-i3925-vaults-library-boundaries/) also leave the audit. The scope is **262
functions and 386,587 bytes**, all with a placement audit. The identity gate
is open while the two weak owners are undecided. No whole-node claim.

## Evidence

Run at the repository root with Python 3.14 and Capstone 5.0.7.
The live option additionally checks the 139 other registrations against the checkout.

```sh
p=research/work-items/RE-001-node115-vaults-owned-inventory
python3 -B "$p/verify.py" --live
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline run](offline.log) checks the exact unwind extents, set differences and
registration IDs. The verifier decodes each external function from its FDE start,
resolves seven RIP-relative Location records through ELF RELATIVE entries and
checks two direct destinations. It rejects one changed displacement per witness.
