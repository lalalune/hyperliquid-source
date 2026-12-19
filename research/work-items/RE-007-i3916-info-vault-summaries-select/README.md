# RE-007 node #115: vault-summary filtered clone (info-api)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #3916 (risk part p01; the functions were on its allocation list or are drop glue of the same type).
Crate: `src/node115-info-vault-summaries-select`, rustc 1.95.0, ThinLTO, 8 codegen units, dependencies from the repository vendored sources.

## Result

3 complete FDEs, 852 bytes: every byte outside relocation fields is equal (806 raw-equal bytes, 48 bytes in relocation fields).
The relocation fields are masked, not linked: the compiled object leaves them unresolved. This is a partial packet and changes no gate.

| Owner | Windows | Bytes | Raw-equal |
|---|---:|---:|---:|
| rust-core | 3 | 852 | 806 |

**Checked for each window.** The FDE extent and every byte outside relocation fields. The relocation fields (allocator, memcpy, handle_error and unwrap_failed imports, the BTreeMap clone_subtree call, the panic Location) are masked, not linked.

**Observed.** 0x294ef80 walks 0x78-byte records from `{ptr, end, &leader, &cutoff}`. Each step copies the 21-byte `Option<[u8; 20]>` leader to the stack; with tag 1 it keeps a record whose 20 bytes at +0x5c equal the leader, otherwise one whose u64 at +0x40 is at least the cutoff. A kept record is cloned: the String at +0x20 first, then the f64 at +0x38 and the bool at +0x70 are held across the relationship clone (tag 2 clones a BTreeSet of 20-byte keys through 0x245e760), then the rest is copied. None is tag 3. Its only caller is 0x235d840, which 0x2a4a560 calls under the vault-summary cache lock; RE-012-node115-vault-summaries-cache-read already maps this record (name, vaultAddress, leader, tvl, isClosed, relationship, createTimeMillis). 0x230f770 is called by 0x235d840 and 0x23297e0; 0x5b23760 has the same bytes and is called by 0x5b4d2c0, which has the shape of 0x23297e0.

**Inferred.** The source is `summaries.iter().filter(|s| leader.map_or(s.create_time_millis >= *cutoff, |l| s.leader == l)).cloned().collect()` with `leader: &Option<[u8; 20]>`. A `match leader { Some(l) => .., None => .. }` on the copied value let LLVM unswitch the loop in a scratch build; `map_or` keeps the per-step copy that #115 has. The derived Clone order needs the name first and the relationship after tvl and isClosed; the declaration order of src/info-api/src/response/vault_summaries.rs gives the same bytes, and other orders that keep those constraints do too, so the exact field order is not proved. Both functions are standard-library code instantiated for the type and are tagged rust-core; the info-api component is the owner of the type and the call path.

**Not matched.** The caller 0x235d840 (792 bytes, Vec::from_iter) does not match: its build here is shorter, and #115 inlines the drop of the first element in its cleanup path. One company function (`child_addresses`) was tried; it did not change that body. No other attempt is logged here.

**Build devices.** `child_addresses` is company: without it the drop_in_place bodies differ. codegen-units is 8 in Cargo.toml. Scratch sweeps of other counts and of other source forms are not logged in this packet; offline.log records only the committed build.

## Reproduce

    python3 research/work-items/RE-007-i3916-info-vault-summaries-select/verify.py            # committed bodies against the target
    python3 research/work-items/RE-007-i3916-info-vault-summaries-select/verify.py --rebuild  # compile again, require identical bodies
    python3 -m unittest tests.test_info_vault_summaries_select_115

## Windows

| Extent | Bytes | Owner | Function |
|---|---:|---|---|
| `0x294ef80..0x294f19e` | 542 | rust-core | Cloned<Filter<slice::Iter<VaultSummary>>>::next of the vault-summary read path: leader filter or creation cutoff, then the derived VaultSummary clone |
| `0x230f770..0x230f80b` | 155 | rust-core | drop_in_place::<VaultSummary>: the name String and, for the Parent relationship, the child-address BTreeSet |
| `0x5b23760..0x5b237fb` | 155 | rust-core | drop_in_place::<VaultSummary> layout (second instance) |
