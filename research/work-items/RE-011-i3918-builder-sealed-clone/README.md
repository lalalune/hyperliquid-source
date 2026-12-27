# RE-011 #3918 — two sealed block clones used by the HyperEVM builders

- Component `evm`. The question is whether the builder calls near block publication copy the same structure in both code regions.
- Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All target addresses are original ELF virtual addresses.
- Research base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Independent Rust probe in `harness/src/main.rs`. Dependency versions and checksums are in `harness/Cargo.lock`. Tool and output versions are in `offline.log`.
- Status is two relocation-qualified object comparisons. The inferred type names describe the layout and do not establish provenance of the original Rust definitions.

## Reproduce

From the repository root on x86-64 Linux with Rust 1.95.0 (LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, a C build toolchain for jemalloc and a populated offline Cargo cache, run

```sh
PACKET=research/work-items/RE-011-i3918-builder-sealed-clone
(cd "$PACKET" && sha256sum -c MANIFEST.sha256)
python3 -B "$PACKET/compare.py" --out work/evm-builder-clone-115
```

The script prints and runs each locked offline Cargo command. It builds the probe for static inspection and never runs either executable. The packet was recorded with `--record` and checked again without that flag. Use a fresh output directory for an uncached replay. The two compilation variants per candidate differ only in spelling out the release profile's optimization level on the second invocation. They share the dependency cache. The script compares post-ThinLTO code, relocation records, FDEs and LSDAs from the matching object symbols across the two builds.

## Evidence

The inventory's private callee at `0x2a1ec90` has three direct calls in builder `0x29a6b90`. The other two builders use a different copy. All nine call sites were decoded from their containing FDEs. The two bodies each decode through a normal return and the final cleanup call. The raw caller bytes, helper stride instructions, FDEs, LSDA bytes, source symbols and complete lists of raw mismatches are in [records.json](records.json).

| Target range, exclusive end | FDE / LSDA | Direct callers inside the builders |
| --- | --- | --- |
| `0x2a1ec90..0x2a1f3a8` | `0x116b674` / `0x250664` | `0x29a939e`, `0x29a95a3`, `0x29a95f1` |
| `0x567a810..0x567af4d` | `0x136a864` / `0x3bdaf8` | `0x560473c`, `0x5604934`, `0x5604981`, `0x5608717`, `0x560890f`, `0x5608964` |

At `0x2a1eca7` the source state word at +0x300 is compared with 2. On equality two 16-byte loads at +0x309 and +0x319 copy the cached value. The header uses a dynamic call through the word at +0x40. At `0x2a1f222..0x2a1f247` the two vector inputs come from +0x330 and +0x348. The optional vector at +0x360 uses a high-bit niche and a 48-byte copy stride. A 0x330-byte prefix and three 24-byte vector representations form a 0x378-byte result. Both copies have indirect calls through `[rax]` and `[rax+0x20]`.

The two pairs of direct vector clone callees are `0x2322710` / `0x2322f80` and `0x5b48d60` / `0x5b45d00`. Their element strides are 0x150 and 0x300. Cleanup uses those strides in reverse order at `0x29f26d0` / `0x29e5db0` and `0x563fcd0` / `0x562a0c0`. The harness pins each destination, checks the stride in the callee and records the corresponding object symbol. It checks the relative targets of the allocator, allocation error and cleanup panic slots. The ELF imports resolve `memcpy` and `_Unwind_Resume`, the latter through the PLT at `0x63f0a50`.

## Implementation and comparison

A derived clone of a sealed header containing `once_cell::sync::OnceCell<B256>`, followed by Alloy's `BlockBody<EthereumTxEnvelope<TxEip4844>>`, explains both bodies. The locally declared header uses the public field types from `alloy-consensus` 2.1.1. Compile-time assertions compare every field offset with `Header` and check the sizes and body offsets. The release probe uses `tikv-jemallocator` 0.6.0, overflow checks, optimization level 3 and ThinLTO. A counterexample with the external `Header` directly and one codegen unit produces only 500 bytes. Its entire unmatched object body and relocations remain in the baseline record. Local derive inlining with one and two codegen units produces the following results.

| Codegen units | Instructions | Raw equal bytes | Actual relocation bytes | Equal outside relocations | Mutations rejected |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 298 | 1,764 / 1,816 | 52 | 1,764 / 1,764 | 1,816 / 1,816 |
| 2 | 309 | 1,812 / 1,853 | 52 | 1,801 / 1,801 | 1,853 / 1,853 |

[objects.bin](objects.bin) concatenates the unmodified compiler-emitted function sections. Only the 13 four-byte fields per object from its own ELF RELA table enter `tools/byte_progress.compare`. Each has addend -4 and kind PLT32 or GOTPCREL. The expected node destinations are checked separately. A mutation at each byte position, including relocation bytes, must fail the combined comparison. The probe compares CFI instructions after the FDE header and LSDA reference, ignoring trailing DW_CFA_nop padding. For the second body the source FDE is 88 bytes and the target FDE 84. Both 60-byte LSDAs compare exactly.

## Results and limitations

Across two selected bodies there are zero raw-equal, two relocation-qualified and zero unmatched final candidates. The external-header control remains an unequal-extent alternative. The comparisons support a shared layout and code-generation explanation. They leave open the exact original dependency graph, helper bodies, dynamic vtable identity, linker placements, CIE/personality binding, complete builder code and whole ELF. No gate change is requested.

Next, validate the builder's ownership transfer of the cloned block into the downstream output slots and establish the associated drop paths independently.
