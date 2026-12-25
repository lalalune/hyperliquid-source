# RE-002-i3929-rr04-data-and-executable-integration

Unified binary-grounded `RR-04` (*Data and executable integration*, `docs/SCOPE.md` Row 4) audit for GitHub Issue `#3929` targeting Linux x86-64 `hl-node #115`.

- **Target artifact:** `artifacts/node/115/hl-node` (105,896,032 B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, never executed)
- **Status:** `open`. The static ELF structure is audited. The requirement stays open while `.text` FDEs and
  non-`.text` bytes are uncompared and no linked executable reproduces the #115 layout. (An earlier version also named
  `4/7` `DT_NEEDED` libraries as a blocker; the rebuilt `hl-node` links all 7, see
  [RE-012-i3929-hl-node-integrated-executable](../RE-012-i3929-hl-node-integrated-executable/README.md).)

### Corrections of 2026-12-25

- The coverage part read every file in `research/byte-windows/` and not the 5,232 rows inside `research/byte-windows.json`.
  It now reads the index and the shards that the index lists. Seven shard files on disk are not listed; their 23
  windows are all registered under other rows, so nothing was lost.
- An FDE now counts as matched only when windows cover every byte of it, not when a window has the same start.
- "99.87% classified" was too high as stated: 435 of those pointers were in a fall-through bucket that accepted
  anything. Each pointer now needs a rule that names what it points to, and the result is 52,267 of 52,267.

## 1. 100% Global Initialization & Termination Closure (`.init_array` & `.fini_array`)

| Section | Entries | Accounted | Breakdown |
| --- | ---: | ---: | --- |
| `.init_array` (`0x63f36c8`, `1,344 B`) | `168` | **`168/168 (100.0%)`** | `167` byte-matched `native-libraries` static ctors, including GCC CRT `frame_dummy`, + `1` byte-matched `rust-std` (`ARGV_INIT_ARRAY`) |
| `.fini_array` (`0x63f36c0`, `8 B`) | `1` | **`1/1 (100.0%)`** | GCC CRT `__do_global_dtors_aux` (`0x14193a0`) |

Current-main attribution note: registered window `node115-crt-14193e0` now owns the exact 9-byte `frame_dummy` body at `0x14193e0` under `native-libraries` (`RE-002-node115-crt-object-windows/records.json`). The live audit therefore counts it in `native-libraries` and leaves `init_array_crt_entries` empty. This is an ownership-attribution refresh, not a target or source code mismatch; all `168/168` initializers remain accounted for.

## 2. Every `.data.rel.ro` relocation has an identity (`52,267 / 52,267`)

- **`.text` pointers:** `28,236 / 28,236` are exact `.eh_frame` FDE starts (`13,973` unique functions).
- **`.data` pointers:** `571 / 571` are followed at `+8` by a `.data.rel.ro` Rust vtable pointer.
- **External symbols (`R_X86_64_64`):** `922`, C++ ABI and RTTI vtables and `__cxa_pure_virtual`.
- **`.rodata` pointers (`20,328`):** `8,475` file names of panic Locations, `9,511` Rust string slices, `1,105` string
  pointer arrays, `801` short C strings, and `436` others:

| Kind | Pointers | Evidence |
| --- | ---: | --- |
| C++ RTTI names longer than 63 bytes | 329 | the word before each is the external `type_info` vtable pointer |
| hashbrown's static empty control group `0x450150` | 62 | sixteen `ff` bytes, bucket mask 0 |
| ICU4X normalizer and property tables | 15 | one run of `{table, count}` records at `0x6460818..0x64609d8` |
| empty C strings | 15 | `0x4376fd`; 12 are the unnamed jemalloc nodes below |
| zlib 1.3.1 static tables | 7 | inside the matched `0x64da160` window |
| read one by one | 8 | next table |

| Slot | Points to |
| --- | --- |
| `0x641b4c8` | h2 `Ping::SHUTDOWN`, bytes `0b 7b a2 f0 8b 9b fe 54` (`h2-0.3.26/src/frame/ping.rs:16`): right operand of the `assert_eq!` in `0x17a5b10` with the text `pending_ping should be for shutdown` (`proto/ping_pong.rs:108`) |
| `0x648e5d8`, `0x648e5e8` | the constants 1 and 0 of the state hash option tags ([scl](../RE-009-i11359-compact-locus-scl/README.md), [ust](../RE-009-i11359-compact-locus-ust/README.md)) |
| `0x64ab8b0..0x64ab8d0` (4) | stake requirement tables of the four chains ([staking](../RE-008-node115-staking-governance-and-requirements/README.md)) |
| `0x64c72e8` | `tracing_core`'s `NONE` dispatcher: a zero-sized subscriber, so the address holds no value (inferred from the vtable with size 0 beside it) |

- **`.data.rel.ro` self-pointers (`2,210`):** `813` C++ RTTI, `776` vtables and function tables, `552` string tables, and
  the `69` that were open before: **the child links of jemalloc's `mallctl` tree**.

### The `mallctl` tree

[audit.py](audit.py) walks the tree from `super_root_node` at `0x64da4c0` with the node layout of jemalloc's `ctl.h`. It
reaches 464 named nodes, 395 of them leaves with a handler function. The walk passes 11 index functions; each forms the
address of exactly one unnamed `super_*_i` node, where it continues. The tree uses each of the 69 open slots once and
no other. [ctl_source.py](ctl_source.py) compares it with the vendored `ctl.c` of tikv-jemalloc-sys 0.6.1: the 18 plain node
arrays that are reached through named children agree in names, order and kind (165 entries). The arrays below an index
function and the two macro-built mutex arrays are walked but not compared with the source.

Limit: the string rules are heuristics on the pointed-to bytes and the next word. An identity says what a pointer refers
to; it is not a byte comparison of the section.

## 3. Coverage on 2026-12-25

| Functions | Matched | Bytes |
| --- | ---: | ---: |
| referenced from `.data.rel.ro` | `13,934 / 13,973` (`99.72%`) | the 39 open ones hold 186,573 B, listed in `rr04_audit.json` |
| CIE `0x0` (Rust, no LSDA) | `82,452 / 82,631` | `98.98%` |
| CIE `0x39672c` (Rust, LSDA) | `46,979 / 48,005` | `92.42%` |
| CIE `0x730230` (C++) | `4,677 / 4,677` | `100%` |

Uncompared non-`.text` bytes, from the data window registry:

| Section | Open | Size |
| --- | ---: | ---: |
| `.rela.dyn` | 897,312 | 1,457,352 |
| `.gcc_except_table` | 558,278 | 2,900,276 |
| `.eh_frame` | 513,364 | 7,803,772 |
| `.rodata` | 191,063 | 7,792,192 |
| `.data.rel.ro` | 85,888 | 964,136 |
| `.got` | 60,672 | 60,672 |
| `.eh_frame_hdr` | 49,616 | 1,082,516 |
| `.data` | 4,389 | 66,536 |
| `.plt` | 4,464 | 4,464 |
| `.init_array` | 1,344 | 1,344 |
| `.init`, `.fini`, `.fini_array`, `.tdata`, build ID | 98 | |

`.comment` (209 B) is not loaded and is also uncompared; section 4 reads its text.

## 4. Toolchain & ABI Alignment (`.comment`)

All 4 `#115` `.comment` stamps verified directly from the binary:
- `rustc version 1.95.0 (59807616e 2026-04-14)` -> matched by `rust-toolchain.toml` (`1.95.0`) and `src/hl-node/Dockerfile` (`rust:1.95.0-bookworm@sha256:...`).
- `Linker: LLD 22.1.2` -> matched by Rust 1.95.0 bundled LLD.
- `GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0` -> matched by `ubuntu:24.04@sha256:...` runtime.
- `clang version 22.1.0-rc2` -> LLVM 22 `-sys` compilation.

## Reproduce

```sh
python3 research/work-items/RE-002-i3929-rr04-data-and-executable-integration/audit.py            # about 10 s
python3 -B research/work-items/RE-002-i3929-rr04-data-and-executable-integration/ctl_source.py
python3 -m unittest -v tests/test_rr04_data_and_executable_integration_115.py
```
