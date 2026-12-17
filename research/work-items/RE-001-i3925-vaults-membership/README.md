# RE-001 #3925 · Vault membership on nonempty trees

Linux x86-64 hl-node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and registry baseline `9882750696`. MIT. Static only.

## Which ledger writers do vault operations reach?

The [RE-007 inventory](../RE-007-node115-vaults-closure/records.json) supplies
13 upper-half callers. [calls.txt](calls.txt) pins the instruction bytes,
load sites, GOT slots and destinations for 238 calls across their 28,737
bytes. Capstone decodes the complete unwind extents. Of these calls, 83
are direct, 146 use RIP-relative memory, and nine use a register whose
preceding load reads the memcmp slot. The register association is a linear
disassembly observation. RELATIVE uses its .rela.dyn addend and GLOB_DAT
uses its .dynsym name. No runtime binding is assumed.

Six direct calls reach credit at 0x4472ea0. Four calls via 0x64e7170
reach debit at 0x447db40, two from 0x44a97b0 and one each from 0x44ae810
and 0x44af2f0. Another indirect call at 0x44ae5ad reaches 0x44ae810.
Counting only direct calls misses both debit and this internal edge.

| Upper .text FDEs | Unique | Bytes | Without equal-extent registry entry |
| --- | ---: | ---: | ---: |
| Direct destinations | 32 | 17,898 | 3 |
| GOT destinations | 13 | 11,388 | 2 |
| All destinations | 45 | 29,286 | 5 |
| Including callers, deduplicated | 53 | 48,402 | 9 |

The nine gaps are listed in [offline.log](offline.log). This snapshot
excludes pending PR #11379. The counts refresh on replay. A registry
entry says nothing here about callee equivalence. The set includes shared
dependencies, excludes lower addresses, imports, the unwind PLT, tail
jumps and transitive edges, and cannot determine complete vault ownership.

## Does membership depend on all 20 key bytes?

[base-movements](../RE-001-node115-vault-weight-update/base-movements/README.md)
left nonempty traversal open. Both writers take the root at context+0x128,
read length at node+0xe6 and compare keys at node+8 with stride 20.
On a miss they follow children at node+0xe8 or pass the leaf, insertion
index and key to the insertion routine. The calls at 0x4473006 and
0x447dca6 compare 20 bytes via memcmp. The addition and subtraction
overflow reports carry different Locations, qtys/mod.rs line 834 and
qtys/impl_ntl.rs line 70 respectively.

The repository instruction interpreter models the two full writer FDEs
and occupied entry at 0x4717ed0, with hooks for hash, probe, memcmp,
insertion and returning overflow diagnostics. Each fixture supplies an
occupied balance row independently of membership, and a synthetic tree
of 1, 11 or 19 ascending keys. The two-level case uses separators 84
and 168. Reachability of every fixture from live state is unknown.
The insertion hook checks leaf, index and key without mutating the tree.
The comparison covers lookup and insertion decisions only, excluding
splits, allocation, unwind and subsequent operations on the same tree.

[probe.rs](probe.rs) exercises the existing Rust BaseLedger::apply and
checks its member set against a separate BTreeSet with traced ordering.
[cases.txt](cases.txt) records every input, row result, report count,
insertion flag and compared key sequence. Keys differ at byte 0, 10 or
19, with all other bytes 0x55. Across 1,170 cases the two clean builds
agree with all 6,138 comparisons, 612 misses and 390 overflow reports.
Shortening memcmp to 19 bytes changes 124 of 130 last-byte zero movements.
Changing ADD to SUB only in the interpreter changes 195 of 195 selected
credits. No captured code was executed. No masked comparison, window,
first-party credit or gate change. Full source matches for both writers
and the six outstanding upper vault bodies remain open.

## Offline replay

From repository root with Python 3, Capstone, pyelftools and Rust 1.95.0

```sh
p=research/work-items/RE-001-i3925-vaults-membership
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-vault-weight-update/Cargo.toml
python3 -B tools/vaults_registry_i3925.py --overlaps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
