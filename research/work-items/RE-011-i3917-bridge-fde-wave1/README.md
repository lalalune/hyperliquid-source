# RE-011-i3917-bridge-fde-wave1

Clean-room `#![forbid(unsafe_code)]` Rust `1.95.0` compiled-byte reconstruction and zero-peeking relocation placement for **6 previously uncompared first-party `bridge` (`#3917`) FDEs (`3,355 B`)** in Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched `#115` FDEs (`6 / 6` = `3,355 / 3,355 B`, `100.00%` raw-equal, `0` non-reloc diffs)

| Window ID | `#115` VA Range | Bytes | Relocs Placed | Semantic Role |
|---|---:|---:|---:|---|
| `node115-i3917-bridge-w1-4d38b00` | `0x4d38b00..0x4d38c10` | `272` | `1/1` | `btree::search::search_linear` on `LeafNode<EthEventId, DepositVotes72>` (`len` at `+0x2dc`) |
| `node115-i3917-bridge-w1-57facc0` | `0x57facc0..0x57fadf7` | `311` | `3/3` | `VecDeque<(EthEventId, DepositVotes72)>::binary_search_by` (ring-buffer split + intra-packet `0x57e5d80` calls) |
| `node115-i3917-bridge-w1-57e5d80` | `0x57e5d80..0x57e5f38` | `440` | `2/2` | `slice::binary_search_by` on `[(EthEventId, DepositVotes72)]` (`136 B` stride) |
| `node115-i3917-bridge-w1-514e940` | `0x514e940..0x514ec38` | `760` | `2/2` | `BTreeMap<[u8; 20], [u64; 4]>::ExtractIf::next` (retaining keys NOT in `&BTreeSet<[u8; 20]>`) |
| `node115-i3917-bridge-w1-514ec40` | `0x514ec40..0x514ef38` | `760` | `2/2` | `BTreeMap<[u8; 20], [u64; 4]>::ExtractIf::next` (retaining keys IN `&BTreeSet<[u8; 20]>`) |
| `node115-i3917-bridge-w1-57f96f0` | `0x57f96f0..0x57f9a1c` | `812` | `5/5` | `VecDeque<(BridgeReqKey, [u64; 8])>::binary_search_by` (`96 B` stride, inlined split-slice binary search) |

## Zero-Peeking Relocation Witnesses

Every one of the `15` placed relocations is computed strictly from ELF metadata, existing registered non-`bridge` witnesses, or intra-packet compiled symbols—never by peeking target `.text` bytes:
- `memcmp@GOTPCREL` (`0x64df480`): resolved from `#115` `.rela.dyn` + `.dynsym` (`R_X86_64_GLOB_DAT` for `memcmp`).
- `btree::node::Handle::remove_kv_tracking` (`0x4d33d30`): resolved from existing registered window `node115-coll-w12-4d33d30` in `byte_progress.load_registry(ROOT)`.
- `slice::binary_search_by` (`0x57e5d80`): intra-packet target matched independently at `0x57e5d80` (`440/440 B`).

## Verification & Controls

- Deterministic double-build (`--double-build`): two independent `rustc 1.95.0` builds (`--edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C lto=thin -C codegen-units=16 --emit=obj`) produce byte-identical `unlinked.bin` and `placed.bin`.
- Clean-room unit tests (`--test-rust`): `3/3` behavioral unit tests pass under `rustc 1.95.0 --test`.
- Negative controls: `15/15` `+8 B` target-VA shift controls rejected, `6/6` single-bit corruption controls rejected, `6/6` byte-reversal controls rejected.
- Staged `byte_progress.load_coverage` verification: zero VA overlap with all registered `node115` windows and exact `6/6` raw-equal (`3,355/3,355 B`) accounting.

```bash
python3 -O research/work-items/RE-011-i3917-bridge-fde-wave1/verify.py --double-build --test-rust
python3 -O -m unittest -v tests/test_bridge_i3917_fde_wave1_115.py
```
