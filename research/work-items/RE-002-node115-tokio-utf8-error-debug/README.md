# RE-002 #3929 · Three Utf8Error formatters in node #115

Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Three 221-byte FDEs were compared with an H2 FlowControl formatter of equal length in the original same-extent census. That comparison failed on two non-relocation bytes in each case. A standalone Rust probe selects `core::str::Utf8Error`'s Debug implementation. Its compiler body matches every non-relocation byte at the three sites. The prior H2 candidate remains in the original census, and the new comparisons support attribution to rust-core.

| FDE start | Utf8Error | valid_up_to | error_len | Original raw | Compiler raw | Local executable raw |
|---|---|---|---|---:|---:|---:|
| 0x14bba70 | 0x4645ca | 0x4645d3 | 0x4645de | 187 | 189 | 190 |
| 0x2b7b980 | 0x60c166 | 0x60c16f | 0x60c17a | 187 | 189 | 189 |
| 0x2e58110 | 0x61a708 | 0x61a711 | 0x61a71c | 187 | 189 | 189 |

The three literal columns give independent addresses in the capture's read-only data. Each formatter uses RIP-relative loads at function offsets 31, 60 and 100. The checks decode those instructions, follow each reference and require the expected text. Substituting the former FlowControl name fails every literal check. No observed address is inserted into the compiler body or the linked probe.

The standalone post-ThinLTO object matches 567 of 663 raw bytes, including 567 of 567 bytes outside 24 relocation fields. The genuine local link independently matches 568 of 663 bytes. All three complete FDEs still differ from the capture in both comparisons. `records.json` records the raw differences and previous comparisons. `local-link.json` covers the executable. Each single non-relocation flip, omitted field, wrong literal and earlier body fails the corresponding check.

## Offline replay

Use rustc 1.95.0, GNU readelf, Python 3, Capstone and pyelftools. No third-party Rust dependencies are required. From the repository root run

```sh
packet=research/work-items/RE-002-node115-tokio-utf8-error-debug
scratch=$(mktemp -d)
for tag in a b
do
    python3 -B "$packet/compare.py" --build --target-dir "$scratch/$tag"
done
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Both fresh roots produced identical objects, executables and comparison files. Use `--output-dir` with a fresh path to inspect differences on another system. All binaries were read statically.
