# RE-002 raw JSON parsing in node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Three complete registered FDEs in the `vendored-crates` dependency match directly after placement. The counts below compare the original unlinked compiler bodies with the linked bodies.

| Registry ID | Method | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| node115-rmp-json-w13-5c513a0 | ignore_integer | 580 | 586 | 2 |
| node115-rmp-json-w13-5c51880 | peek_invalid_type | 746 | 775 | 9 |
| node115-ovf-vendor-5c51d70 | deserialize_raw_value | 1,714 | 1,768 | 17 |
| Total | | 3,040 | 3,129 | 28 |

The [earlier helper comparison](../RE-002-node115-serde-json-helper-link/) reproduced the first method using two trial assignments. This packet gives independent placements for both. Do not add those six bytes to an earlier trial-inclusive total. No new addresses, witnesses or data sections count toward coverage here.

## Source and placement

The [release survey](../RE-002-node115-serde-json-release-sites/) found four releases compatible with the source positions. The locked probe uses the unmodified public [serde_json 1.0.152 archive](https://static.crates.io/crates/serde_json/serde_json-1.0.152.crate), SHA-256 `1741ab7a6cc54a03a89b5d563ed60075c277d9e3cfa73ad0c1f23f23974703c6`, with raw_value, overflow checks and Rust 1.95.0. Existing crate and licensing attributions remain unchanged. Each compiler section agrees with the corresponding original census digest. The compatible release and features do not identify the build graph.

* The ELF digest and complete .text FDE extents are checked before placement. None of the three measured code ranges supplies a target operand. The disjoint 631-byte parse_integer method has only one compatible FDE. Its two named references place peek_error and error. ParserNumber's three references distinguish invalid_type from invalid_value, whose unlinked code is identical. The [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/) 85-byte Error::fix_position template agrees at the ordered location and calls the same error wrapper. The regular library's 91-byte fix_position variant has a different length.
* Unique disjoint reader matches place the named StrRead::parse_str and SliceRead::ignore_str through their GOT entries. Between ParserNumber and ignore_str exactly two of 44 compatible write_char functions occur. Their direct references both select 0x5c57df0 from 35 compatible reserve functions. This proof does not use the earlier [reserve comparison](../RE-002-node115-serde-json-reserve-link/), which used a field of deserialize_raw_value. The libcore methods are checked against the toolchain archive. The complete 1,184-byte slice_error_fail_rt entry and its return reference select the correct 10-byte slice_error_fail thunk.
* Ordered runs of 12 parser and 7 reader Location records include de.rs 1186:34, 1176:38 and read.rs 570:9, 743:29. The reader run rejects the second copy of 743:29. The 1.0.140 comparison gave 1184:34 and 1174:38. The 1.0.154 comparison gave 597:9 and 778:29. Both comparisons used raw_value and unbounded_depth.
* The compiler's non-mergeable unreachable message immediately precedes the 309 powers of ten. Together they occur once, whereas the message occurs 151 times. This anchors the ordered 132-byte table sizes. All 33 source branch destinations for each of the first two tables are instruction boundaries. Applying their 66 PC-relative data relocations gives both whole tables at 0x9453a4 and 0x945428. The adjacent third table is used only for its source section size. Its separate Value::deserialize template did not give a matching whole FDE.
* The [record](linked-comparison.json) preserves candidate sets, uncredited witnesses, table hashes and every code binding. The 11 PLT32, 9 GOTPCREL and 8 PC32 fields use signed little-endian S+A−P. Final byte masks are empty. Moving each binding by eight fails all 28 controls. The 1,757 alternate assignments produce 6,008 byte differences. One-bit corruptions at all 3,129 source positions fail or change the result. All three one-byte shifted origins fail.

## Replay

Use Python 3.14, pyelftools, Capstone, GNU ar, Rust 1.95.0 and an offline Cargo cache containing the locked packages. Run from the repository root.

```sh
set -e
p=research/work-items/RE-002-node115-json-raw-parser-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Three independent build directories produced the same outputs. Static analysis only. No executable from the captured node or probe was run. This check covers three code bodies and makes no claim about complete exception data, remaining code, version uniqueness or full dependency equivalence.

```text
82d39d0930c776fb91a839a339fd37f95307ae42e885bdcd89992e46a58ad4db source-code.bin
fcbc5b86aea86195fcf210e26fa1fca75f711eca390539bf16a2bdae7f5d8cc3 linked-code.bin
a466cd0ece9319e0ff13a1247366695304434c5e3a512831c341dc7fcfb6aba0 linked-comparison.json
```
