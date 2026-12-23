RE-001: node 115 `drop_in_place::<Result<T, rmp_serde::decode::Error>>` for more niche values
=============================================================================================

- Component ID: foundation, dependency `rust-core` (was `vendored-crates`; retagged by [RE-002-node115-core-owner-corrections-3](../RE-002-node115-core-owner-corrections-3): drop_in_place glue is core) (rmp-serde 1.3.0 error type inside generic `Result` drop glue)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (byte comparison against independently compiled bodies) plus explicit unknowns
- Registry: 56 new windows, 4,256 bytes, in the shard `research/byte-windows/foundation-rmp-result-drop-variants.json` (ids `node115-rmpresult-variant-*`). None overlaps a window registered before this packet.

Question
--------

The registered window `node115-w3-thinlto-rust-core-484e310` (76 bytes) is `drop_in_place::<Result<serde_json::Value, rmp_serde::decode::Error>>`: it compares the word at offset 0 with the `Err` niche 2^63 + 5, tail-calls the drop of the `Ok` value otherwise, and drops the seven-variant `rmp_serde::decode::Error` through a jump table (an `std::io::Error` drop or a `String` free). A masked shape census over the FDE index found unregistered complete `.text` FDEs of this shape that differ only in the niche constant (2^63 + 1, + 13 or + 20). Does rustc 1.95.0 reproduce them for an `Ok` type with the same niche?

Method
------

`harness/` is a project-authored workspace (MIT) with the dependency set and profile of `RE-002-node115-rmp-serde-json-monomorph-census/harness` (rmp-serde 1.3.0, serde 1.0.229, serde_json 1.0.154, `tikv-jemallocator =0.6.0`; release, opt-level 3, overflow checks, ThinLTO; built for `x86_64-unknown-linux-gnu`). `build.py --generate` writes `harness/lib/src/lib.rs`: for each k in `NICHES` (1, 5, 13, 20), three structs whose first field consumes exactly k values of the capacity niche at offset 0 (`Option<Vec<u8>>` for k = 1, otherwise an enum with one `Vec<u8>` variant and k unit variants), followed by `Box<[u8]>`/`Box<[u32]>` fields (drop glue without a larger niche) and a `[u64; i]` tail. Each struct is decoded with `rmp_serde::from_slice`, and a function pointer to `drop_in_place::<Result<S, rmp_serde::decode::Error>>` is taken. `build.py --build` (save-temps) extracts the 24 bodies (some functions are emitted in more than one codegen unit) and their relocations into `bodies.bin` and `bodies.json`.

`build.py --match` (or `--register`) first recompares registered windows of the same length; the canonical window 0x484e310 is reproduced by the k = 5 bodies and gives the allowed binding (the `_rjem_sdallocx` GOT slot). It then compares every unregistered complete `.text` FDE with each compiled body of the same length using `tools/byte_progress.compare`. A window is accepted only if:

1. the comparison is relocation-qualified: every byte outside the four recorded four-byte relocation fields is equal;
2. the GOT field resolves to the same slot as in the registered window;
3. both direct tail-call fields (the `Ok` value drop and the `std::io::Error` drop) resolve to `.text` FDE starts;
4. the jump-table field resolves into `.rodata` and all seven table entries (32-bit offsets from the table) land inside the candidate function.

Result
------

See `offline.log` for the commands and raw output.

| Metric | Value |
| --- | ---: |
| Niche values compiled / bodies extracted | 4 / 24 |
| Registered windows reproduced by this harness | 1 (0x484e310) |
| Accepted new windows (niche 2^63 + 1 / + 13 / + 20) | 56 (52 / 2 / 2) |
| Bytes compared | 4,256 |
| Raw-equal bytes | 3,458 |
| Relocation fields bound to the registered window | 56 |
| Direct tail-call and jump-table fields | 168 (56 `Ok` drops to 48 distinct FDE starts, 56 `std::io::Error` drops to 2 FDE starts, 56 jump tables) |
| Candidates rejected on a destination check | 0 |

`offline.log` also lists every complete `.text` FDE that is relocation-qualified against a compiled body: the 56 accepted here and the registered canonical. Two clean builds produced the same `bodies.bin` SHA-256 (both recorded in `offline.log`).

Inferences
----------

- Each window is the drop of `Result<T, rmp_serde::decode::Error>` for some `T` whose word at offset 0 carries a capacity niche with exactly k values already used, so that `Err` is 2^63 + k. The harness structs are layout-equivalent representatives, not the original types; the 48 distinct `Ok` drop callees suggest at least 48 distinct `T`.

Unknowns and limitations
------------------------

- The original `T` types and the identity of the `Ok` drop callees are not established. Those fields count as relocation-qualified bytes only.
- Caller-based ownership is not established. The windows carry the foundation component with the `rust-core` dependency tag; a matching generic library body is not foundation completion.
- No gate is requested. The foundation `identity` gate remains false.

Reproduce
---------

```sh
make fde-index
python3 research/work-items/RE-001-node115-foundation-rmp-result-drop-variants/build.py --generate --build --match
python3 -m unittest tests/test_foundation_rmp_result_drop_variants_115.py
```

`--build` needs the rustc 1.95.0 toolchain and the crates in `harness/Cargo.lock` (output in `work/rmpres-target`). The test needs only the committed files and the target.
