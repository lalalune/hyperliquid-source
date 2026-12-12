# RE-002 · ruint hexadecimal formatting

[Fourteen LowerHex FDEs](linked-code.bin) match all 4,216 bytes in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. These prior windows gain 325 exact bytes over their unlinked sections. Static analysis at baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`. Neither the node nor the harness was run.

| Baseline group | FDEs | Before linking | Exact bytes | Wrong bytes in control |
|---|---:|---:|---:|---:|
| [chrono and uint](../RE-002-node115-chrono-uint-wave18-census/census.json) | 8 | 3,183 | 3,424 | 154 |
| [revm and alloy](../RE-002-node115-revm-alloy-wave18-census/census.json) | 3 | 264 | 300 | 21 |
| [wave 4](../RE-002-node115-thinlto-wave4-census/census.json) | 3 | 444 | 492 | 30 |

The [parser and formatting packet](../RE-002-node115-ruint-text-link/README.md) describes the wave 3 scratch build of [ruint 1.20.0](RUINT-LICENSE-MIT) with [Rust 1.95.0](RUST-LICENSE-MIT). The 428-byte monomorphization appears in an [alloy-trie 0.9.5](ALLOY-TRIE-LICENSE-MIT) object, the 100- and 164-byte ones in harness objects. All three independent source hashes agree with earlier records. The complete equal-length FDE candidate sets agree after excluding source relocation fields for discovery.

## Prefix placement and controls

[The report](linked-comparison.json) preserves all 63 PC32 and 22 GOTPCREL fields, source and target hashes, candidate reference counts, placement trials and failures. The GOT entries use the earlier addition-overflow helper and the unique RELATIVE pointer to the named pad_integral function. The eight file records for fmt.rs at 170:9 come from the section's compiled file, line and column and the unique vendor path. Assign the records in caller order.

Four copies of the 16-byte lowercase alphabet and 113 occurrences of the two-byte prefix `0x` appear in .rodata. The placement procedure excludes all bytes of the fourteen measured FDEs before scanning the remaining .text for RIP-relative LEA patterns. These are potential references, without a claim of complete instruction decoding. The most referenced candidates supply the shared core alphabet at 0x455d40 (340 references) and shared prefix at 0x4790cd (200 references). Each 428-byte source section also references a separate local prefix. Reusing the shared prefix for those eight fields leaves 24 wrong bytes.

For the eight local copies, consider all 88 occurrences of `0x` with no outside LEA hit. Assign them in increasing order of function and literal addresses. Minimize the sum over functions of the distance from its start to a nearby outside LEA plus a weight times the distance from that LEA's referenced data to the proposed prefix. Use all outside LEA patterns within 32 KiB of each start whose referenced address lies in .rodata. The procedure tests powers of two from 8 through 1,024 as weights. The most frequent complete assignment is selected before comparing function bytes. The exact minimizing locations for each weight and their outside references are retained. This is a layout hypothesis tested on these functions. It does not establish a general linker rule.

| Weight | Wrong bytes after linking |
|---|---:|
| 8 | 2 |
| 16 | 1 |
| 32, 64, 128, 256 | 0 |
| 512, 1,024 | 2 |

The final comparison uses source addends and these placements, without masks or measured displacements as placement inputs. Selecting the next record and local prefix, replacing the shared literals by their runners-up and shifting the GOT references by eight bytes rejects all fourteen functions with 205 differences. Decimal formatting, serialization and whole-dependency coverage remain open.

Two separate scratch builds gave identical code and placements. Their first reports differed only in the compiler-generated numeric suffixes of ThinLTO symbols. For example, the same internal symbol ended in `.llvm.1804606251653261646` and `.llvm.7211717306809179386`. The replay resolves complete ELF symbol names and omits only these numeric suffixes from the displayed names. Source section hashes, every linked byte and all destinations remain unmodified.

## Offline replay

Use the [preceding offline build](../RE-002-node115-ruint-text-link/README.md#offline-replay) through the wave 3 Cargo build, keeping the same shell variables. It uses Rust 1.95.0, pyelftools 0.33, the pinned archive and the scratch wave 3 manifest and lockfile patches.

```sh
packet=$r-ruint-hex-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" \
  "$tmp/w3/$target/release/deps" "$tmp/w3_revm41/Cargo.lock"
```

```text
714522cbb62db03d74aa8be4dc3686fbbb3eb8b947e92429a0b0b58c20d3e6fc  linked-code.bin
80a5b5159829705034f7f05fbbb2494f45e0c1f83398759803c16a2fd7e9eea7  linked-comparison.json
```
