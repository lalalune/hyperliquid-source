# RE-012 gossip configuration file decoding and startup admission

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `08dc1e31e365a1631eb4cec79e651b3040abba67`.

The previous reloader took a caller-supplied decoder. This change supplies the
file decoder and connects the working-directory override to both source-built
run commands in offline dry-run mode. The CLI checks an override before it
opens or creates a checkpoint. A missing or nonregular override leaves the
existing dry-run path available. A malformed file, empty root list or chain
mismatch produces a diagnostic. The dry-run exit status is a property of the
source-built CLI.

## Observations and interpretation

| Native observation | Reconstructed behavior |
| --- | --- |
| At `0x5645019` and `0x5645024`, two overlapping 16-byte loads construct the 27-byte relative filename `override_gossip_config.json`. In the no-explicit-roots branch `0x5645036` tests for a regular file. Startup enters `0x57d25e0` at `0x56450c3`. There, `0x57d260d` obtains the timestamp before `0x57d263d` calls the decoder. The reloader reaches that same decoder at `0x57d304d`. | Startup and reload share one parser. Startup records the observed stamp. The established reload gate suppresses reads of unchanged files and permits a retry after a failed decode. |
| In the file-success branch, `0x5645c56` compares the requested chain byte with the loaded byte. A mismatch reaches the assertion helper through `0x5645d74`. The empty-root branch uses the explicit assertion literal at `0x92a75d`. | The CLI's offline validation rejects a chain mismatch and requires at least one root. A standalone decode can represent an empty list. |
| `0x1500c37` recognizes the raw two-byte prefix `~/`. Slot `0x64e0918` leads to the shared lazy StaticConfig at `0x64f06c0`. The helper formats its home field, a literal slash and the complete remaining byte slice. `0x1500d20` follows metadata and checks `S_IFREG`. The dispatcher selects the last normal component and compares its final extension against `rmp` through `0x159fca0`. | Only that prefix expands, retaining extra slashes and non-UTF-8 suffix bytes. A final case-insensitive ASCII `.rmp` selects binary input. A bare dotfile `.rmp` uses JSON. |
| `0x50dbe3c` reads text with a UTF-8 check at `0x5ca4c25`. After `0x5257e79` calls the JSON visitor, the mask at `0x5257ed7` permits only space, tab, CR and LF at the end. `0x50dbe04` reads bytes, and the alternate route sets binary mode, empty marker lookahead and depth 32 before `0x50dbf7b`. Success proceeds directly to the payload copy. | JSON requires one complete value followed by JSON whitespace. MessagePack decodes one value and permits unread trailing bytes. The binary decoder enforces the native nesting budget. |
| Both visitors bind the same six field names. Three missing-field arms and six duplicate-field arms per format carry independently checked name pointers and lengths. The JSON map join `0x5262be4..0x5262c99` resolves absent optional values. The visitors also deserialize the fields in positional order. | Required fields are `root_node_ips`, `try_new_peers` and `chain`. Defaults are an empty `reserved_peer_ips`, absent `n_gossip_peers` and false `split_client_blocks`. Unknown fields are skipped. The optional count retains the distinction between zero and omission. |
| The JSON root variant checks the two bytes `Ip`. `0x58cb8d5` appends four-byte values in order. Reserved entries use the IPv4 visitor at `0x525f3f0` and the ordered insertion helper at `0x51d3ca0`, including byte-swapped key comparisons. | Roots retain duplicates and input order. Reserved IPv4 addresses are deduplicated in address order. Human-readable IPv4 strings and binary octet sequences use their respective Serde representations. |

The release's public runbook gives working examples with a home-directory
launch. The file gate itself receives the unprefixed relative filename.
[Public node instructions](../../../../upstream/node/README.md)

## Source and build evidence

The independently written schema calls published Serde, serde_json and
rmp-serde. These packages are needed for the two typed input formats and their
distinct handling of keys, tuples, integer bounds, nested values and enum
payloads. Both supported Cargo roots resolve exclusively to local paths,
including in the offline Docker build. All 16 package versions and archive
checksums match the existing [public-package comparison lock](../RE-002-node115-serde-monomorph-wave3-census/harness_main/Cargo.lock).
The [license inventory](packages.tsv) records upstream licenses and checksums.
An original archive verification compares all 600 vendored file payloads.
Cargo vendor omits source-control attributes and ignore files from some archives.

`native.tsv` records 17 unwind extents and their full hashes, 93 instructions,
ten relative relocations and nine decoded mutation controls. The verifier
checks instruction boundaries by decoding each selected FDE from its start.
Coordinates are linked ELF virtual addresses. These are static observations.
The target was read as data. The package versions support a working reconstruction.
Exact original dependency features, allocator and error representations, native
fatal exit behavior, default peer selection, live gossip scheduling, network
operation and byte equivalence remain open. The runtime preserves its previous
effective peer-limit fallback when the serialized count is absent.

## Reproduce

From the repository root, with the pinned Rust toolchain and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-012-node115-gossip-config-decoder/verify.py
cargo +1.95.0 test --locked --offline --release --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --locked --offline --release --manifest-path src/hl-node/Cargo.toml
python3 -B tests/test_node115_gossip_config_decoder.py -v
python3 -B -m unittest discover -s tests -p test_hl_node_workspace_115.py -v
```

Passing `--archives <directory>` to the verifier additionally checks the
original package archives against the previously recorded Cargo.lock.
[Offline fixture results](offline.log) and [container run](container.log)
record the executed checks.
