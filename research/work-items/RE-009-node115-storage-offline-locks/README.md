# RE-009: build the nested node #115 storage crates without a crates.io cache

- Component: `storage`. Issues: #3929 (release requirement 3), #3910.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation about this repository's build inputs. No claim is made about the
  dependency versions inside the captured binary, and no gate changes.

## Question

Can `rocksdb-checkpoint`, `checkpoint-hash` and `archive-block` under `src/node115-db` be built from
files in this repository alone? They were the last first-party locks that needed crates.io.

## Before and after

| Crate | Locked packages | From crates.io | Tests, all features |
| --- | ---: | ---: | ---: |
| `rocksdb-checkpoint` | 55 → 51 | 40 → 0 | 2 pass |
| `checkpoint-hash` | 281 → 88 | 251 → 0 | 10 pass |
| `archive-block` | 367 → 174 | 309 → 0 | 21 pass |

The "after" tests ran with an empty `CARGO_HOME`. The previous manifests with a filled registry cache
pass the same number of tests. No version changed: every package left in a lock was in the old one.

## What changed

- 96 published packages are added under `src/node115-db/vendor/`. [packages.tsv](packages.tsv) lists each
  version, license, published archive digest, file count and tree digest. Other packages resolve to trees
  already in `src/`.
- 17 manifests are trimmed. Cargo locks an optional dependency even when only a weak feature string names
  it, which brought in over 190 packages that never compile here, `windows-sys` and three `ark-ff`
  generations among them. `TRIM` in [vendor.py](vendor.py) names each removed dependency. The tool refuses to
  remove one that is neither optional nor gated to another platform, and checks that nothing else in the
  manifest changes. `cargo tree` on the previous manifests shows that no removed edge was compiled.
- `base64` 0.20.0 loses `warnings` from a `deny` list. Cargo caps lints for registry packages but not for
  path packages, so the published file does not build from a path.
- `libloading`'s tests, which include two Windows DLLs, and `vcpkg`'s test data are left out.
- 13 packages were published without a license file. `ADDED` records the upstream commit each text came from.
- `PATCHED` pins files changed after vendoring. [RE-012-i11358-native-rocksdb](../RE-012-i11358-native-rocksdb/README.md)
  changed `librocksdb-sys`'s `build.rs` and added `bindings-x86_64-unknown-linux-gnu.rs` (1,774 files now), the
  recorded bindgen output its offline x86-64 Linux build copies instead of running libclang.

`librocksdb-sys` builds RocksDB 8.1.1 from its bundled C++ source and runs `bindgen`, so a C++ compiler and
libclang must be installed. Those are system requirements this change does not remove.

## Reproduce

```sh
p=research/work-items/RE-009-node115-storage-offline-locks
python3 $p/vendor.py --self-test
python3 -m unittest tests.test_storage_offline_locks_115
for c in rocksdb-checkpoint checkpoint-hash archive-block; do
  CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --all-features \
    --manifest-path src/node115-db/$c/Cargo.toml
done
```

With the 96 `.crate` files and 13 license texts downloaded, `vendor.py --archives DIR` also compares every
file with its archive. That comparison was run for this packet and its output is in [offline.log](offline.log).

Negative controls: a changed byte, a missing license, an extra file, trimming a live dependency and
trimming an absent one are all rejected.

## Limits

The research packets that depend on these crates by path keep their own locks, which still use crates.io:
Cargo applies a `[patch]` table only from the root manifest. They are evidence probes, not node sources.
