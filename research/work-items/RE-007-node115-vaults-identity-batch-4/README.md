# RE-007 (#3925) batch 4: follower equity projection

- Component `vaults`. Target Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 4 codegen units,
  `#![forbid(unsafe_code)]`. External crate: `tikv-jemallocator` 0.6.0 (the global allocator).

## Question and result

Does independently authored Rust reproduce the complete FDE of the follower equity projection?

| FDE | Function (inferred name) | Bytes | Outside relocations | Raw equal |
| --- | --- | --- | --- | --- |
| `[0x44ab020, 0x44ab49b)` | `follower_equity` | 1147 | 1091/1091 | 1092 |

Yes, relocation-qualified, with one stand-in described below. The component `identity` gate stays false.

## Observations

- The result is `max(0, share * equity)` as an `i64`. `share` is the `f64` at +0x00 of the follower record.
  An account that does not follow the vault gets 0, and the vault's equity is not computed for it.
- `equity` is inlined: the vault's own amount plus that of every child, the logic matched separately at `0x44aad40`.
- The product is limited to the `i64` range before the cast, and a non-finite product becomes 0. The two range
  compares stay separate, which rustc emits when the bounds are arguments of a function in another crate.
- The follower map has two forms, a sorted deque and a B-tree. The deque entry is 72 bytes: a 20-byte key, then the
  48-byte record at +0x18.

## Stand-in: the zero path

The target keeps "not a follower" as a separate block, `0x44ab13f` (`xor eax,eax; jmp`). A plain `return 0` is folded
into the common exit: 1170 bytes, with other register assignments. The harness puts
`compiler_fence(Ordering::SeqCst)` there. The fence emits no instruction, but keeps the block, and the whole function
then matches; `black_box(())` gives the same result.

This shows that something without machine code sits on that path in the target. It does not show what. A fence is not
claimed to be in the original source. Several dozen forms of the lookup and the caller without a marker were tried;
none matches.

## Masked operands

| Operand | Reconstruction | Target |
| --- | --- | --- |
| `0x44ab067` | `memcmp` GOT | slot `0x64dfb50` |
| `0x44ab10f` | `VecDeque` binary search | `0x45578e0` |
| `0x44ab165`, `0x44ab364` | vault amount stub | `0x44a9430` (batch 3) |
| `0x44ab3cd` | overflow location | `.data.rel.ro` `0x648b9c0`, `l1/src/qtys/mod.rs:834:1` |
| `0x44ab3d3` | event report stub, separate crate | slot `0x64e4ea8` |
| `0x44ab422`, `0x44ab430`, `0x44ab444` | -2^63, 2^63 | `.rodata` `0x459808`, `0x459360`, same eight bytes |
| `0x44ab455` | largest `f64` below 2^63 | `.rodata` `0x458e50`, same eight bytes |
| `0x44ab480`, `0x44ab48f` | std B-tree unwrap locations | `.data.rel.ro` `0x646ebd8`, `0x646aa60` |
| `0x44ab486`, `0x44ab495` | `unwrap_failed` GOT | slot `0x64df830` |

## Inferences and limits

- Type, field and method names are inferred. Unread fields are padding in the harness.
- The vault amount and event report bodies are stubs and are not compared. The harness location contents differ from
  the target's.
- The match holds at 4 codegen units, the committed setting, and at 5.
- Other sources could give the same bytes. No captured binary was run.

## Replay

```bash
p=research/work-items/RE-007-node115-vaults-identity-batch-4
cargo +1.95.0 fetch --locked --manifest-path "$p/harness/Cargo.toml"   # only if crates are not cached
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_vaults_i3925_identity_batch4_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The tests flip a non-relocation byte, shift the FDE start and load the window through
`tools/byte_progress.py`. Output is in [offline.log](offline.log).
