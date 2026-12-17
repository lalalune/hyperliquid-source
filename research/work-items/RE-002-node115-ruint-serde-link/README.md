# RE-002 · ruint decimal formatting, serialization and writer methods

[Twenty-nine FDEs](linked-code.bin) match all 7,542 bytes in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. At baseline `1be086991fa0c2cfed7c72961074473ba3140f56`, fifteen prior sections gained 741 matching bytes. Fourteen unregistered sections add 515 exact bytes. Static analysis only. Neither node nor the harness was run.

| Method | FDEs | Before linking | Exact bytes | Wrong bytes in control |
|---|---:|---:|---:|---:|
| Display for Uint | 4 | 3,904 | 4,208 | 136 |
| Serialize for Uint | 9 | 2,001 | 2,382 | 267 |
| sub_x86_64 | 1 | 88 | 96 | 2 |
| Display for ParseError | 1 | 293 | 341 | 23 |
| StackString::write_str, 128-byte buffer | 3 | 246 | 306 | 26 |
| Write::write_fmt adapters | 11 | 125 | 209 | 43 |

[The original wave 3 harness](../RE-002-node115-thinlto-wave3-census/w3_revm41/Cargo.toml) is rebuilt using the [same scratch ruint 1.20.0 pin and resolver output](../RE-002-node115-ruint-text-link/README.md) as the parser group. Sources include [ruint](RUINT-LICENSE-MIT), [Rust 1.95.0](RUST-LICENSE-MIT), [serde 1.0.229](SERDE-LICENSE-MIT) and [serde_json 1.0.154](SERDE-JSON-LICENSE-MIT). [The report](linked-comparison.json) records each ID, ELF member, section hashes, raw counts, individual fields and controls. It omits only per-build numeric LLVM suffixes from displayed symbol names. All lookups use the full names.

## Placement

The prior rows are from the [ThinLTO standard and vendor](../RE-002-node115-thinlto-std-vendor-census/census.json), [wave 2](../RE-002-node115-thinlto-wave2-census/census.json), [wave 3](../RE-002-node115-thinlto-wave3-census/census.json) and [wave 4](../RE-002-node115-thinlto-wave4-census/census.json) censuses. Require exact source hashes, prior target hashes, FDE boundaries and complete equal-length candidate sets after excluding only source relocation fields for discovery.

Recover the writer tables independently from the source table bytes and the three RELATIVE pointers to matching write_str, write_char and write_fmt FDEs. The first two slots identify the buffer types. The third slot selects eleven 19-byte adapters from 83 equal instruction patterns. When two tables name the same adapter, use the one whose first two methods are closer together in .text. The adapter's PC32 field must then refer back to that table. The 128-byte buffer tables also select three further write_str FDEs. Each uses the source-location copy associated with the nearest [previously verified write_str](../RE-002-node115-ruint-text-link/README.md). The new FDE starts are as follows.

| Kind | Addresses |
|---|---|
| write_str | 0x2b414c0, 0x41c9040, 0x5101000 |
| write_fmt | 0x2a916c0, 0x2a91700, 0x2a91720, 0x41c6cd0, 0x41c6d10, 0x41c6d30, 0x50ed1a0, 0x50ed1e0, 0x50ed240, 0x5bdb730, 0x5be1ca0 |

For placement by outside references, first exclude every measured byte from a scratch copy of .text. Scan remaining RIP-relative LEA, direct call and jump patterns, and indirect calls. These patterns support a layout hypothesis without proving all instruction boundaries. Use the nearest outside reference to a matching helper for repeated serde_json and reserve calls. For repeated literals use the nearest outside reference, except for the 200-byte decimal table. Its most referenced copy has 265 outside hits. Slots for memcpy and __udivti3 follow from the dynamic import and the earlier named helper. Other GOT slots point to independently matched helper FDEs.

Three choices require additional evidence.

* Two GOT slots point to the same Display helper at 0x1689420. Only 0x64e0a98 has outside indirect calls. All three supporting sites are recorded.
* The 256-byte buffer serializers use the writer table adjacent to the corresponding 64-byte serializer table. The decimal displays use the table with the nearest write_str. Location records use the compiled file suffix, line and column and the node's complete vendor string. For repeated copies choose the one nearest the writer table. The matching fmt::Error debug table lies nearest that location.
* One debug table has no outside references. Its helper at 0x5be2d20 independently matches the compiled Debug body when its Error text is immediately before the candidate unwrap message at 0x94221c. This discriminates that copy from the nearest outside use.

Using the first Display slot, the nearest write_str table for serialization and the nearest outside unwrap message leaves 27 differences across eight FDEs. Changing each destination to the next candidate or shifting single placements by eight bytes rejects all 29 FDEs with 497 differences. The final comparisons include all 117 PC32, 83 GOTPCREL and 31 PLT32 fields. No measured field supplies its own destination. Other serializers, deserializers and complete dependency identity remain open.

## Offline replay

Follow the [offline build instructions](../RE-002-node115-ruint-text-link/README.md#offline-replay) through the wave 3 Cargo build, retaining the same shell variables. Run from the repository root with pyelftools 0.33. Two independent Cargo target directories reproduced these hashes.

```sh
packet=$r-ruint-serde-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" \
  "$tmp/w3/$target/release/deps" "$tmp/w3_revm41/Cargo.lock"
```

```text
f6ee2025fa1e72e1bbdda16e210a4664a205ab7e7904d7df5a09be111069ce97  linked-code.bin
b04db99b7927cf9f5cb8c7458462bf7d8f410b8e18d0b0e0988d31f3db85a73e  linked-comparison.json
```
