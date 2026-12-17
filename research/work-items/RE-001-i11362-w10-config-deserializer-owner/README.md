# RE-001 / #11362 / #3929: owner of 0x14a1ed0

**Finding:** `0x14a1ed0` is the `ApiSecrets` map-deserialization visitor instantiated with vendored rmp-serde map access. Assign its application/schema ownership to **constants / base ApiSecrets**, with **Serde-derived visitor code and inlined rmp-serde decoding** recorded separately. Do not assign the complete function to rmp-serde merely because its panic locations name that dependency.

The type name and field strings are observations. The source-level label `ApiSecrets Deserialize Visitor::visit_map<rmp_serde MapAccess>` is an inference from the caller ABI, MessagePack map dispatch, field-specific duplicate checks and visitor type evidence; it is not a recovered mangled symbol. The exact generic spelling, source span and original macro expansion remain unknown. `base/src/api_secrets.rs` is corroborating source evidence in the previously traced configuration initializer, not a path directly referenced by this FDE. The whole function's source owner cannot be established from panic paths alone.

- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Checkout: `8ee9a7fa1deca8f230e9ba63c0c5f2c5d4e2fbb7`; latest fetched reference checked: `73554a0fc5dfef8d45202e6e06b6f009c626c443`.
- Scope: this one previously unowned 24,071-byte FDE, its incoming direct edge, outgoing calls, RIP-relative data and focused type-identification chain. No implementation, byte-comparison credit, inventory registration or completion gate.
- Before: residual-ledger-s3 supplies only a neighbor-based `dependency:vendored-crates` lead; the Serde visitor-link packet identifies called field-identifier error methods, not the parent application's type. No README on the fetched main identified this exact address. After: binary-backed application type, deserialization role and dependency distinction below.

## Static evidence

All addresses are linked ELF virtual addresses; no process rebase or captured execution. `measurements.json` records full native relocation entries, instruction bytes for transfers, exact source slices and their references. `raw-evidence.txt` contains compact decoded excerpts; the replay regenerates both.

| Measurement | Result |
| --- | --- |
| FDE record / CIE / LSDA | `0x1045f30` / `0x103d604` / `0x1721a4` |
| Half-open extent | `0x14a1ed0..0x14a7cd7` |
| Bytes / instructions | 24,071 / 4,713, decoded without gaps from FDE start |
| Complete extent SHA-256 | `c0e8f3fac8bb0bbd93ef9fc5cb4d03c49f1f1aa40fea62e9ab84a7266d753012` |
| Incoming direct calls/jumps | One call, `0x14ad8f9`, in `0x14ad7c0..0x14adff4` |
| Incoming relocation addends equal to entry | Zero |
| Outgoing calls/external jumps | 220: 131 direct, 62 RIP-slot, 27 register-indirect transfers |
| RIP-relative references / duplicate-field names | 160 / 17 |

The FDE is parsed from `.eh_frame`, rather than inferred from a seed or next address. Full linear decoding supports the extent; it does not prove all instruction reachability. The incoming scan searches E8/E9 displacements in every file-backed executable section, then validates each candidate against decoding from its containing FDE start. There were zero rejected candidates and zero unframed candidates for this target. Register-indirect incoming calls and other address-computation idioms are not exhausted by this census.

### Caller and type chain

1. Caller `0x14ad7c0` recognizes the MessagePack fixmap range by comparisons at `0x14ad812`/`0x14ad816` and masks the count with `0x0f` at `0x14ad81a`. At `0x14ad8e3` it stores the deserializer pointer into a local record; at `0x14ad8e8` it stores the count at record +8. `rsi` is that record and `rdi` is output scratch at call `0x14ad8f9`. The callee reads the count from `[rsi+8]` at `0x14a1f6a` and the deserializer pointer from `[rsi]` at `0x14a1f82`.
2. The same caller invokes error visitor `0x155df10` at `0x14ad97a`. Its expected-value vtable is `0x63fe1d0`. RELATIVE relocation at vtable +24 (`0x63fe1e8`) names formatter `0x15609b0`.
3. That formatter supplies exactly 17 bytes at `0x467689`: **`struct ApiSecrets`**. This proves a type association independent of address proximity.
4. The field-identifier method called by the target at `0x14a33a1` is `0x155dc40`, whose separate vtable `0x63fe210` leads to `0x1560970` and `field identifier`. That shared field visitor is not the evidence for the application's name.

### Schema-specific body and dependency paths

The duplicate-field branches begin at `0x14a63d0`. They construct a pointer/length pair for a field, use the compressed `duplicate field` template at `0x43351a`, and call error constructor boundary `0x14a9620`. The 17 exact fields, with instruction addresses and lengths, are in `duplicate_fields` in the measurements. They include `chain_to_replica_s3_bucket`, `eth_chain_to_rpc_provider_to_keys`, `internal_ips`, `s3_bucket`, the Slack-channel fields and `visor_remote`. These are static schema names, not runtime values; no configuration or credential file was read.

Three relocated location descriptors point to the 61-byte build-path string at `0x43ca47`, `/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/decode.rs`:

| Descriptor | Line:column | Selected instruction references |
| --- | --- | --- |
| `0x63f85b0` | 621:17 | `0x14a1f85`, `0x14a7170` |
| `0x63f85c8` | 569:17 | `0x14a7182`, `0x14a7213` |
| `0x63f85f8` | 588:17 | `0x14a7167`, `0x14a7204` |

They establish decoder source provenance for these inlined checks. They do not override the explicit ApiSecrets type and schema-specific visitor body. `0x63f8470` instead describes `failed to fill whole buffer`; it is recorded as an error string, not a source location.

The existing [replica bucket packet](../RE-015-replica-bucket-presence-115/README.md) assigns the matching configuration schema to constants and traces its JSON path, expressly leaving the binary-format path outside its scope. This packet revalidates initializer `0x1568b20`'s references at `0x1568b75` and `0x1568d25` through relocations to `base/src/api_secrets.rs`. That corroborates the application/source allocation; this packet does not independently reconstruct the complete JSON-to-cell chain or claim the binary visitor is called by that initializer.

## Replay and checks

Run from repository root, offline, with Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. GNU objdump 2.42 was used for independent manual inspection with `-d -Mintel --start-address=0x14ad7c0 --stop-address=0x14ad920`. The replay uses Capstone x86-64, detail enabled, no skip-data mode, and applies only `R_X86_64_RELATIVE` for pointer resolution. External GOT symbols are retained separately. No comparison masks or transplanted bytes are used.

```sh
python3 -B research/work-items/RE-001-i11362-w10-config-deserializer-owner/replay.py
(cd research/work-items/RE-001-i11362-w10-config-deserializer-owner && sha256sum -c MANIFEST.sha256)
```

Default replay compares regenerated evidence to saved files and fails on drift. `--write` regenerates only the two evidence outputs within this packet. The authenticated target digest is checked before interpretation. Entry-minus-one, exclusive-end and interior-not-entry boundary controls pass. Raw excerpts are selected only from instruction streams decoded at their owning FDE start. Tool/dependency hashes and exact check outcomes are retained in `checks.json`. `make doctor`, `make verify` and `make -j2 reproduce` passed; verbose logs were placed under ignored `work/w10-*.log`. Final full suite/catalogue validation belongs to the coordinator as instructed.

## Limits and next question

This is ownership evidence, not source equivalence or a reconstructed implementation. The direct callee extent list is complete for observed direct calls; callee internals, register-call resolution, jump-table reachability, exception actions and full data/relocation closure are not proved. The complete source symbol and crate version are unavailable from this evidence. Component assignment is an explicit evidence-backed inference; no shared inventory is edited. No additional function is claimed resolved because this address was not already definitively assigned.

Next: independently rebuild the ApiSecrets-derived map visitor under authenticated Serde/rmp-serde versions and establish full helper/data closure before registering a compared window. Preserve the distinction between application schema ownership and library source contributions.
