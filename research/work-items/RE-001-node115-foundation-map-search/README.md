# RE-001 Wrapped deque searches in the integrated L1 map

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The source baseline is `043140db1f03cf49f10d462436a5f385ad28abb3` plus the integrated map changes.

## Observations

The 995-byte function at `0x2dbaf90` checks for a tree shorter than 32 rows. Its E8 at `0x2dbb0ee` calls `0x24c5280`. The return discriminator in RAX selects a hit on zero. On a miss the unsigned comparison against 63 at `0x2dbb0fc` skips conversion for lengths through 63. The target search takes a pointer to a deque and a pointer to a key. It splits the logical range at the storage wrap, compares the first key of the second slice when present and searches the selected sorted slice with 16-byte row stride. The 289 bytes match the compiled alloc search with no masks. The enclosing lookup still differs in the conversion paths and receives no credit here.

The [same integrated builds](../RE-001-node115-foundation-map-helpers/README.md) emit 103 search symbols, including aliases. The verifier compares complete same-sized #115 FDEs, using only a twelve-byte unmasked prefix to narrow candidates. It retrieves relocations through the symbol's actual section, including when the alias name differs from the section. All matching symbols for a given target have identical bytes and relocation fields.

| Complete alloc searches | Functions | Bytes |
| --- | ---: | ---: |
| Raw identical | 78 | 22,742 |
| Equal outside verified import displacements | 75 | 36,054 |
| Total | 153 | 58,796 |

Of these bytes 57,417 agree before masking. All 375 fields are four-byte R_X86_64_GOTPCREL displacements with addend -4. Each points to `0x64dfb50`, the GLOB_DAT slot for `memcmp` in the captured ELF. Corruption checks flip a nonrelocated byte in each body and redirect one masked field in each importing body. The latter changes survive raw normalization and fail slot validation. [Comparison records](records.json) include the hashes, all matching symbol names and raw differences, with offsets into the [compiled bytes](rebuilt.hex).

These matches establish rust-alloc code coverage. Caller ownership, nominal key/value types, runtime libc selection and full foundation identity remain open. The integrated entry API and tests are MIT. Rust 1.95.0 sysroot code is MIT OR Apache-2.0. The linked allocator keeps the terms in the parent replay.

## Reproduce

Build both map probes as in the [helper packet](../RE-001-node115-foundation-map-helpers/README.md#reproduce). The comparison uses their post-ThinLTO objects without executing the probes or the captured node.

```sh
packet=research/work-items/RE-001-node115-foundation-map-search
for build in c d; do
    python3 "$packet/verify.py" "work/foundation-wave20-integrated/helpers-$build/release/deps"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```

The [integration tests](../../../src/node115-base/tests/map_search.rs) exercise every nonempty split of a deque with 31, 32, 63 or 64 rows. They cover hits, all internal gaps, a trailing miss and removal. The second case follows a wrapped deque through promotion, removals down to 32 and 31, and the next entry lookup. The [offline log](validation.txt) records the two builds' comparisons and the library test results.
