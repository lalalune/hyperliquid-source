# RE-008 · #3926 · QC signer set chain at 0x53492e0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `78e6b9ab4`. The signer collector 0x4e00160 turns certificate signatures
into a set of validators. Do the functions under it follow from the types in
[batch 13](../RE-008-node115-consensus-identity-batch-13/README.md)?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
1,480 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Source](source/consensus_types.rs),
[upstream crate](source/hardfork.rs), [comparison](records.json),
[unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, chain data or networking.

## Findings

| Whole #115 FDE | Bytes | Raw equal | Outside relocations | After S + A - P |
|---|---:|---:|---:|---:|
| 0x53492e0 `BTreeSet<Address>` from signature keys | 415 | 381 | 379/379 | 415/415 |
| 0x5acc370 `Vec<Address>` from signature keys | 856 | 830 | 824/824 | 856/856 |
| 0x53e5830 insertion sort of addresses | 209 | 205 | 205/205 | 209/209 |

- The collector passes a fresh map iterator to the set builder at 0x4e00673.
  Keys are cloned into a list, sorted, then bulk loaded into a tree.
- The map iterator reports its exact length: both ring slices, or the tree
  count. The list reserves from that value.
- Four codegen units with ThinLTO reproduce the chain. The same objects also
  reproduce signature verification, `L1Map` equality, the sorted ring search
  (0x57f54e0) and the tree drop step (0x51dc470). records.json lists them as
  companions. One unit gives a set builder with different contents.
- The long sort is called through the GOT at 0x5349447 while the short sort is
  local. Sorting the same type in an upstream crate gives that result.
- Keys are copied before the allocation. Plain `malloc` lets the compiler move
  the copy after it. The prefixed jemalloc names do not.

## Limits

- The collector itself is compiled here but does not match: 1,307 bytes
  against 1,328. The tree step 0x513b200 does not match either. Both are bound
  by address only.
- The vector growth helper 0x5963a10, tree bulk load 0x4ca9730 and long sort
  0x4f3cef0 are bound by symbol role and address.
- The same bytes occur at other addresses with other callees. Those functions
  were not attributed or registered.
- The exported `use_*` functions and the upstream sort stand in for other
  users. They are not recovered code. Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-14
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-nested-certificate-decision/Cargo.toml
```
