# RE-002 #3929 · Formatting and cleanup helpers in node #115

Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two clean offline builds reproduce 22 complete functions covering 384 raw bytes. Each complete compiler section and the corresponding symbol in the real local executable agree with the capture, with zero differences and no masking. None of these code sections has an ELF relocation. The helper types are selected in ordinary Rust by retaining function pointers. All compiler bytes and local addresses are obtained before the capture is read.

| Probe selection | Bytes each | FDE starts |
|---|---:|---|
| Boxed Debug | 16 | 0x14cb250, 0x2e69510, 0x2e869e0 |
| Referenced Debug | 16 | 0x2e54530 |
| Display for a reference to a Serde expected value | 16 | 0x15ebb90, 0x1717e50, 0x2d49fb0 |
| Referenced Display | 16 | 0x1455e50, 0x146a920 |
| Drop of Option<Waker> | 16 | 0x178dcf0 |
| Display for a reference to an HTTP URI authority | 27 | 0x2e4e180 |
| Display through a reference to a box | 16 | 0x2e68d70, 0x2e85260, 0x5bdb6a0, 0x5c68510 |
| Debug through a reference to a box | 16 | 0x14c28b0, 0x2c7c080, 0x4747b90, 0x5ca6850 |
| Serde Expected for a string slice | 23 | 0x1529d40, 0x26a1970, 0x38dba20 |

## Independent evidence and limits

The static pointer labels identify the selected implementations in the object through their data relocations and in the executable through relative dynamic relocations. The test checks the function symbol, start, complete section length and bytes in both files. The capture's full .eh_frame FDE determines each comparison extent. It must also be referenced by the recorded caller. The ten indirect references check the table slot, payload size and alignment. The other twelve use a direct call or load the function address. The observed dynamic entries are evidence of use only. No captured address is written to a candidate.

The first three selections compile to identical bytes. A direct dispatch through the first trait method can have several owners. For example, the caller of 0x14cb250 formats CompoundPolicy, while the three Serde contexts report invalid lengths or values. The labels identify the comparison source and the observed role. The specific dynamic trait and source attribution are uncertain on shared bodies.

At 0x178e5d0 the H2 stream formatter uses a table with a 16-byte payload, drop slot 0x178dcf0 and an Option formatter referencing Some and None. H2 stream state has optional wakers. At 0x2e4f8b0 the URI formatter writes the scheme separator and loads 0x2e4e180 for its authority. The three string-slice formatters occur in expected-value tables used by Serde visitors or content deserializers. Other small functions may share these implementations. This packet covers only the listed addresses.

Each one-byte flip and each substituted destination fails. The comparison also rejects differing compiler shapes of equal length and records all exact aliases among the nine probes.

## Reproducibility

Use Rust 1.95.0, local Cargo caches, GNU readelf, Python 3, Capstone and pyelftools. Cargo reused the existing locked serde_core 1.0.229 dependency from the repository's RE-015-node115-info-api-identity-batch-9 harness. Fresh offline resolution excluded this yanked version. The smaller lockfile was resolved by Cargo for the probe's own two dependencies with cached bytes 1.11.1 and syn 3.0.10. The version pins are reproducible comparison inputs. The exact node dependency graph remains open.

```sh
packet=research/work-items/RE-002-node115-tokio-format-raw
scratch=$(mktemp -d)
for tag in a b
do
    python3 -B "$packet/compare.py" --build --target-dir "$scratch/$tag"
done
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

`bodies.bin` stores complete post-ThinLTO compiler sections. `records.json` includes compiler and executable provenance, caller checks, FDE extents, raw comparisons and aliases. A different local linker can change executable addresses or hashes. Use `--output-dir` with a fresh path to inspect such differences. No binary is executed.

The default replay verifies the archived provenance digest and rechecks the fresh local executable against its own objects. It requires identical compiler sections and target evidence, allowing build-specific object hashes and local link details to differ between environments. Use `--strict-local` to require identical recorded local output as well. `--output-dir` writes a fresh standalone comparison for inspection.
