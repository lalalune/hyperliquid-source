# RE-002 · Alloy storage root in node #115

The complete `storage_root_unhashed` FDE spans `0x144b500..0x144bc38` in the
Linux x86-64 node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [earlier genesis comparison](../RE-002-node115-alloy-trie-genesis/README.md)
rejected this function because two instruction pairs occurred in the opposite
order. A local change to the Rust writer reproduces the node's order.
All 17 previous literal misses go away. **71 bytes still differ in relocation
fields.** The source change is a code-generation hypothesis. The identity of
the original source revision and any fork remains unknown.

| Unlinked Rust object | Equal raw bytes | Equal outside fields | Full FDE matches outside fields among 10 of this length |
| --- | ---: | ---: | ---: |
| Released alloy-rlp writer, `release.bin` | 1,760 / 1,848 | 1,751 / 1,768 | 0 |
| Spare-capacity writer, `bodies.bin` | 1,777 / 1,848 | 1,768 / 1,768 | 1 |

## Reproduction

From the repository root set `c` to the directory containing the five
crates.io archives named and hashed in [offline.log](offline.log). Populate
the Cargo registry cache for [probe.lock](probe.lock) ahead of time. Use
rustc and Cargo 1.95.0, a native x86-64 Linux C toolchain, Python with
assertions enabled, Capstone and pyelftools. The log records the versions
used here. The repository supplies the digest-checked node, the jemalloc ABI
probe and the FDE reader pinned in the scripts.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-storage
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/trie-storage.XXXXXXXX")
for k in first second
do
    python3 -B "$p/build.py" --archives "$c" "$out/$k"
    python3 -B "$p/compare.py" "$out/$k"
done
```

`build.py` extracts checked copies into a temporary directory, compiles the
release control, then changes the output slice construction in
`alloy-rlp-0.3.16/src/encode.rs` in that directory only. In `encode_fixed_size`
it uses `let mut out = vec.spare_capacity_mut();` in place of the unsafe
slice construction and its comment. This selects the `bytes` writer for
`&mut [MaybeUninit<u8>]`. The released and modified source hashes are in
[records.json](records.json). The probe uses alloy-genesis 2.1.1,
alloy-trie 0.9.5, alloy-primitives 1.6.1, arrayvec 0.7.8, bytes 1.11.1,
nybbles 0.4.8 and ruint 1.20.1. The lock and features describe this probe.
Original source licenses are included alongside the evidence.

The driver retains the conversion of `GenesisAccount` to `TrieAccount`.
It uses 16 codegen units, ThinLTO, level 3 and overflow checks.
`capture.py` saves unmodified object files at link time. Neither the node
nor the probe executable runs. Two independent build directories reproduced
the same two bodies and the report. In each writer configuration 12 of 58
saved objects differed across directories. The reproducibility result is
limited to the checked bodies, fields and observations.

## Checks and limits

Only offsets 1435 through 1451 differ between the two compiler bodies.
Capstone decodes the changed order as an address calculation (`lea`, `add`)
moving before the RLP prefix calculation (`mov`, `or`). No instruction is
reordered in the comparison. The only exclusions are 20 four-byte compiler
relocations with addend −4. Nine of the 80 excluded bytes already agree.
The checker rejects every single literal flip, each missing field, each
one-bit redirection of a native operand and both one-byte shifts of the FDE.

The conversion at `0x144a970` calls this function through the operand at
offset 147. Its body and the six callees below match outside their respective
compiler fields in both configurations. They are corroborating evidence only.

| Native start | Compiler reference |
| --- | --- |
| `0x1449600` | `SpecFromIter` for the storage entries |
| `0x1447070` | `HashBuilder::add_leaf` |
| `0x1441a60` | `HashBuilder::root` |
| `0x144bd00` | `drop_in_place<HashBuilder>` |
| `0x144a680` | `insertion_sort_shift` |
| `0x144c230` | `ipnsort` through slot `0x64dfb68` |

The checker records all native destinations separately, compares four
16-byte constants against compiler symbols and verifies the dynamic imports
for `memcpy` and `_Unwind_Resume`. These observations give no credit for
linker placement, allocator or panic implementations, general writer
equivalence, an entire crate or the whole ELF. All relocation bytes remain
open. No completion gate changes.
